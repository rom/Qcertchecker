package krbscan

import (
	"context"
	"encoding/asn1"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

type kdcPolicy struct {
	realm  string
	users  map[string]bool // user -> preauth required
	etypes map[int]bool
	skew   time.Duration
}

// krbErrorOut mirrors krbError for marshalling (RawValue fields pre-wrapped).
type krbErrorOut struct {
	PVNO      int       `asn1:"explicit,tag:0"`
	MsgType   int       `asn1:"explicit,tag:1"`
	STime     time.Time `asn1:"generalized,explicit,tag:4"`
	Susec     int       `asn1:"explicit,tag:5"`
	ErrorCode int       `asn1:"explicit,tag:6"`
	Realm     asn1.RawValue
	SName     principalName `asn1:"explicit,tag:10"`
	EData     []byte        `asn1:"optional,omitempty,explicit,tag:12"`
}

type etypeInfo2Out struct {
	Etype int `asn1:"explicit,tag:0"`
	Salt  asn1.RawValue
}

func krbErr(code int, realm string, stime time.Time, edata []byte) []byte {
	e := krbErrorOut{PVNO: 5, MsgType: 30, STime: stime.UTC().Truncate(time.Second), ErrorCode: code,
		Realm: explicit(9, kstr(realm)), SName: principalName{NameType: 2, NameString: []asn1.RawValue{kstr("krbtgt"), kstr(realm)}}, EData: edata}
	b := mustMarshal(e)
	return mustMarshal(asn1.RawValue{Class: asn1.ClassApplication, Tag: 30, IsCompound: true, Bytes: b})
}

// asReqIn decodes an AS-REQ (unmarshalling honours explicit tags).
type asReqIn struct {
	PVNO    int `asn1:"explicit,tag:1"`
	MsgType int `asn1:"explicit,tag:2"`
	ReqBody struct {
		KDCOptions asn1.BitString `asn1:"explicit,tag:0"`
		CName      principalName  `asn1:"explicit,tag:1"`
		Realm      asn1.RawValue  `asn1:"explicit,tag:2"`
		SName      principalName  `asn1:"explicit,tag:3"`
		Till       time.Time      `asn1:"generalized,explicit,tag:5"`
		Nonce      int64          `asn1:"explicit,tag:7"`
		EType      []int          `asn1:"explicit,tag:8"`
	} `asn1:"explicit,tag:4"`
}

func mustMarshal(v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func fakeKDC(t *testing.T, p kdcPolicy) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lb [4]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				b := make([]byte, binary.BigEndian.Uint32(lb[:]))
				io.ReadFull(c, b)
				var app asn1.RawValue
				asn1.Unmarshal(b, &app)
				var req asReqIn
				if _, err := asn1.Unmarshal(app.Bytes, &req); err != nil {
					t.Errorf("bad AS-REQ: %v", err)
					return
				}
				realm := rawString(req.ReqBody.Realm)
				user := string(req.ReqBody.CName.NameString[0].Bytes)
				now := time.Now().Add(p.skew)
				var resp []byte
				switch {
				case realm != p.realm:
					resp = krbErr(errWrongRealm, p.realm, now, nil)
				default:
					preauth, ok := p.users[user]
					var offered []int
					for _, e := range req.ReqBody.EType {
						if p.etypes[e] {
							offered = append(offered, e)
						}
					}
					switch {
					case !ok:
						resp = krbErr(errCPrincipalUnknown, realm, now, nil)
					case len(offered) == 0:
						resp = krbErr(errEtypeNoSupp, realm, now, nil)
					case !preauth:
						resp = mustMarshal(asn1.RawValue{Class: asn1.ClassApplication, Tag: 11, IsCompound: true, Bytes: mustMarshal(struct{ X int }{5})})
					default:
						var info []etypeInfo2Out
						for _, e := range offered {
							info = append(info, etypeInfo2Out{Etype: e, Salt: explicit(1, kstr(realm+user))})
						}
						edata := mustMarshal([]paData{{Type: 19, Value: mustMarshal(info)}, {Type: 2}})
						resp = krbErr(errPreauthRequired, realm, now, edata)
					}
				}
				c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(resp))), resp...))
			}(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestKDCWeakEtypes(t *testing.T) {
	port := fakeKDC(t, kdcPolicy{realm: "CORP.EXAMPLE", users: map[string]bool{"Administrator": true, "nopreauth": false},
		etypes: map[int]bool{18: true, 17: true, 23: true}, skew: 10 * time.Minute})
	// Realm comes back via WRONG_REALM when the derived one is wrong.
	r, err := Scan(context.Background(), "127.0.0.1", port, Options{Timeout: 2 * time.Second, Realm: "WRONG.EXAMPLE"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Realm != "CORP.EXAMPLE" || r.Transport != "tcp" || r.PreauthRequired == nil || !*r.PreauthRequired {
		t.Fatalf("%+v", r)
	}
	sup := map[string]bool{}
	for _, e := range r.Etypes {
		sup[e.Name] = e.Supported
	}
	if !sup["rc4-hmac"] || !sup["aes256-cts-hmac-sha1-96"] || sup["des-cbc-md5"] || sup["aes256-cts-hmac-sha384-192"] {
		t.Errorf("etypes %+v", r.Etypes)
	}
	if len(r.PreauthEtypes) != 3 || r.Salt != "CORP.EXAMPLEAdministrator" {
		t.Errorf("preauth info %v %q", r.PreauthEtypes, r.Salt)
	}
	if r.ClockSkew == "" || r.ClockSkew[0] != '9' && r.ClockSkew[:2] != "10" {
		t.Errorf("skew %q", r.ClockSkew)
	}
}

func TestKDCASREPRoastable(t *testing.T) {
	port := fakeKDC(t, kdcPolicy{realm: "CORP.EXAMPLE", users: map[string]bool{"svc_legacy": false}, etypes: map[int]bool{18: true}})
	r, err := Scan(context.Background(), "127.0.0.1", port, Options{Timeout: 2 * time.Second, Realm: "corp.example", Principal: "svc_legacy"})
	if err != nil {
		t.Fatal(err)
	}
	if r.PreauthRequired == nil || *r.PreauthRequired {
		t.Fatalf("%+v", r)
	}
	r, _ = Scan(context.Background(), "127.0.0.1", port, Options{Timeout: 2 * time.Second, Realm: "CORP.EXAMPLE", Principal: "nobody"})
	if r.PrincipalStatus != "unknown principal" || r.Error == "" {
		t.Fatalf("unknown principal: %+v", r)
	}
}

func TestDefaultRealm(t *testing.T) {
	if DefaultRealm("dc01.corp.example.com") != "CORP.EXAMPLE.COM" || DefaultRealm("example.com") != "EXAMPLE.COM" || DefaultRealm("10.0.0.1") != "" {
		t.Fatal("DefaultRealm")
	}
	if b, err := BuildASReq("a", "R", []int{18}, time.Now()); err != nil || b[0] != 0x6a {
		t.Fatalf("AS-REQ must be [APPLICATION 10]: %x %v", b[:2], err)
	}
}
