// Package krbscan probes a Kerberos KDC (TCP/UDP 88) with unauthenticated
// AS-REQ messages (RFC 4120). It learns which encryption types the KDC
// accepts for a principal (KDC_ERR_ETYPE_NOSUPP vs PREAUTH_REQUIRED), the
// etypes and salt offered in PA-ETYPE-INFO2, whether the principal can get
// a ticket without pre-authentication (AS-REP roasting), and the KDC's
// clock. No password is ever sent and no ticket is decrypted.
package krbscan

import (
	"context"
	"crypto/rand"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// Options configure a scan.
type Options struct {
	Timeout time.Duration
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	// Realm to query (upper-case); derived from the host name when empty.
	Realm string
	// Principal used for the probes (default "Administrator", then "krbtgt").
	Principal string
	Now       time.Time
}

// Etype describes a Kerberos encryption type.
type Etype struct {
	ID       int
	Name     string
	Strength string
	Note     string
}

// Etypes lists the probed encryption types (RFC 3961/3962/4757/6803/8009).
var Etypes = []Etype{
	{20, "aes256-cts-hmac-sha384-192", "strong", "RFC 8009"},
	{19, "aes128-cts-hmac-sha256-128", "strong", "RFC 8009"},
	{18, "aes256-cts-hmac-sha1-96", "strong", ""},
	{17, "aes128-cts-hmac-sha1-96", "acceptable", ""},
	{26, "camellia256-cts-cmac", "strong", "RFC 6803"},
	{25, "camellia128-cts-cmac", "acceptable", "RFC 6803"},
	{23, "rc4-hmac", "weak", "RC4/MD4: deprecated (RFC 8429); fast offline cracking (Kerberoasting)"},
	{24, "rc4-hmac-exp", "insecure", "export-grade RC4"},
	{16, "des3-cbc-sha1", "weak", "deprecated (RFC 8429)"},
	{3, "des-cbc-md5", "insecure", "single DES (RFC 6649)"},
	{1, "des-cbc-crc", "insecure", "single DES (RFC 6649)"},
}

// EtypeName names an etype number.
func EtypeName(id int) string {
	for _, e := range Etypes {
		if e.ID == id {
			return e.Name
		}
	}
	return "etype " + strconv.Itoa(id)
}

// Error codes of interest.
const (
	errCPrincipalUnknown = 6
	errClientRevoked     = 18
	errEtypeNoSupp       = 14
	errPreauthRequired   = 25
	errWrongRealm        = 68
	errResponseTooBig    = 52
	errSkew              = 37
)

var errorNames = map[int]string{
	6: "KDC_ERR_C_PRINCIPAL_UNKNOWN", 7: "KDC_ERR_S_PRINCIPAL_UNKNOWN", 14: "KDC_ERR_ETYPE_NOSUPP",
	18: "KDC_ERR_CLIENT_REVOKED", 24: "KDC_ERR_PREAUTH_FAILED", 25: "KDC_ERR_PREAUTH_REQUIRED",
	37: "KRB_AP_ERR_SKEW", 52: "KRB_ERR_RESPONSE_TOO_BIG", 68: "KDC_ERR_WRONG_REALM", 60: "KRB_ERR_GENERIC",
}

// ---------------------------------------------------------------------------
// ASN.1 (RFC 4120 §5)

func kstr(s string) asn1.RawValue {
	return asn1.RawValue{Tag: 27, Class: asn1.ClassUniversal, Bytes: []byte(s)}
}

// rawString extracts a KerberosString from a RawValue that may still carry
// its explicit context wrapper (encoding/asn1 keeps it for RawValue fields).
func rawString(rv asn1.RawValue) string {
	if rv.Class == asn1.ClassContextSpecific {
		var in asn1.RawValue
		if _, err := asn1.Unmarshal(rv.Bytes, &in); err == nil {
			return string(in.Bytes)
		}
	}
	return string(rv.Bytes)
}

// explicit wraps a value in an explicit context tag. encoding/asn1 ignores
// explicit tags on RawValue fields when marshalling, so such fields are
// pre-wrapped and carry no struct tag.
func explicit(tag int, v asn1.RawValue) asn1.RawValue {
	inner, _ := asn1.Marshal(v)
	full, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: inner})
	return asn1.RawValue{FullBytes: full}
}

type principalName struct {
	NameType   int             `asn1:"explicit,tag:0"`
	NameString []asn1.RawValue `asn1:"explicit,tag:1"`
}

type kdcReqBody struct {
	KDCOptions asn1.BitString `asn1:"explicit,tag:0"`
	CName      principalName  `asn1:"explicit,tag:1"`
	Realm      asn1.RawValue  // [2] Realm, pre-wrapped with explicit()
	SName      principalName  `asn1:"explicit,tag:3"`
	Till       time.Time      `asn1:"generalized,explicit,tag:5"`
	Nonce      int64          `asn1:"explicit,tag:7"`
	EType      []int          `asn1:"explicit,tag:8"`
}

type paData struct {
	Type  int    `asn1:"explicit,tag:1"`
	Value []byte `asn1:"explicit,tag:2"`
}

type asReq struct {
	PVNO    int        `asn1:"explicit,tag:1"`
	MsgType int        `asn1:"explicit,tag:2"`
	PAData  []paData   `asn1:"optional,omitempty,explicit,tag:3"`
	ReqBody kdcReqBody `asn1:"explicit,tag:4"`
}

type krbError struct {
	PVNO      int           `asn1:"explicit,tag:0"`
	MsgType   int           `asn1:"explicit,tag:1"`
	CTime     time.Time     `asn1:"generalized,optional,explicit,tag:2"`
	Cusec     int           `asn1:"optional,explicit,tag:3"`
	STime     time.Time     `asn1:"generalized,explicit,tag:4"`
	Susec     int           `asn1:"explicit,tag:5"`
	ErrorCode int           `asn1:"explicit,tag:6"`
	CRealm    asn1.RawValue `asn1:"optional,explicit,tag:7"`
	CName     asn1.RawValue `asn1:"optional,explicit,tag:8"`
	Realm     asn1.RawValue `asn1:"explicit,tag:9"`
	SName     asn1.RawValue `asn1:"explicit,tag:10"`
	EText     asn1.RawValue `asn1:"optional,explicit,tag:11"`
	EData     []byte        `asn1:"optional,explicit,tag:12"`
}

type etypeInfo2Entry struct {
	Etype int           `asn1:"explicit,tag:0"`
	Salt  asn1.RawValue `asn1:"optional,explicit,tag:1"`
	S2K   []byte        `asn1:"optional,explicit,tag:2"`
}

// BuildASReq encodes an AS-REQ for principal@realm offering etypes.
func BuildASReq(principal, realm string, etypes []int, now time.Time) ([]byte, error) {
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<31-1))
	req := asReq{PVNO: 5, MsgType: 10, ReqBody: kdcReqBody{
		KDCOptions: asn1.BitString{Bytes: []byte{0x40, 0x81, 0x00, 0x10}, BitLength: 32},
		CName:      principalName{NameType: 1, NameString: []asn1.RawValue{kstr(principal)}},
		Realm:      explicit(2, kstr(realm)),
		SName:      principalName{NameType: 2, NameString: []asn1.RawValue{kstr("krbtgt"), kstr(realm)}},
		Till:       now.Add(24 * time.Hour).UTC().Truncate(time.Second),
		Nonce:      n.Int64(),
		EType:      etypes,
	}}
	b, err := asn1.Marshal(req)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassApplication, Tag: 10, IsCompound: true, Bytes: b})
}

// reply is the decoded KDC answer.
type reply struct {
	asRep     bool
	err       *krbError
	etypeInfo []etypeInfo2Entry
}

func parseReply(b []byte) (*reply, error) {
	var app asn1.RawValue
	if _, err := asn1.Unmarshal(b, &app); err != nil {
		return nil, fmt.Errorf("not a Kerberos message: %w", err)
	}
	if app.Class != asn1.ClassApplication {
		return nil, errors.New("not a Kerberos message")
	}
	switch app.Tag {
	case 11:
		return &reply{asRep: true}, nil
	case 30:
		var e krbError
		if _, err := asn1.Unmarshal(app.Bytes, &e); err != nil {
			return nil, fmt.Errorf("KRB-ERROR: %w", err)
		}
		r := &reply{err: &e}
		if len(e.EData) > 0 {
			var pas []paData
			if _, err := asn1.Unmarshal(e.EData, &pas); err == nil {
				for _, pa := range pas {
					if pa.Type == 19 { // PA-ETYPE-INFO2
						asn1.Unmarshal(pa.Value, &r.etypeInfo)
					}
				}
			}
		}
		return r, nil
	}
	return nil, fmt.Errorf("unexpected Kerberos message type %d", app.Tag)
}

// ---------------------------------------------------------------------------
// Transport

type prober struct {
	addr      string
	o         Options
	transport string
}

func (p *prober) exchange(ctx context.Context, msg []byte) (*reply, error) {
	if p.transport == "" || p.transport == "tcp" {
		r, err := p.tcp(ctx, msg)
		if err == nil {
			p.transport = "tcp"
			return r, nil
		}
		if p.transport == "tcp" {
			return nil, err
		}
	}
	r, err := p.udp(ctx, msg)
	if err == nil {
		p.transport = "udp"
	}
	return r, err
}

func (p *prober) dial(ctx context.Context, network string) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, p.o.Timeout)
	defer cancel()
	if p.o.Dial != nil {
		return p.o.Dial(dctx, network, p.addr)
	}
	var d net.Dialer
	return d.DialContext(dctx, network, p.addr)
}

func (p *prober) tcp(ctx context.Context, msg []byte) (*reply, error) {
	c, err := p.dial(ctx, "tcp")
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(p.o.Timeout))
	out := binary.BigEndian.AppendUint32(nil, uint32(len(msg)))
	if _, err := c.Write(append(out, msg...)); err != nil {
		return nil, err
	}
	var lb [4]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lb[:])
	if n > 1<<20 {
		return nil, errors.New("Kerberos reply too large")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, err
	}
	return parseReply(b)
}

func (p *prober) udp(ctx context.Context, msg []byte) (*reply, error) {
	c, err := p.dial(ctx, "udp")
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(p.o.Timeout))
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	b := make([]byte, 65535)
	n, err := c.Read(b)
	if err != nil {
		return nil, err
	}
	return parseReply(b[:n])
}

// ---------------------------------------------------------------------------

// DefaultRealm derives a realm from a host name (kdc.corp.example.com →
// CORP.EXAMPLE.COM).
func DefaultRealm(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	parts := strings.Split(strings.TrimSuffix(host, "."), ".")
	if len(parts) < 3 {
		return strings.ToUpper(strings.Join(parts, "."))
	}
	return strings.ToUpper(strings.Join(parts[1:], "."))
}

func allIDs() []int {
	var out []int
	for _, e := range Etypes {
		out = append(out, e.ID)
	}
	return out
}

// Scan probes the KDC at host:port.
func Scan(ctx context.Context, host string, port int, o Options) (*model.KerberosResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	realm := strings.ToUpper(o.Realm)
	if realm == "" {
		realm = DefaultRealm(host)
	}
	if realm == "" {
		return nil, errors.New("Kerberos realm unknown: pass --krb-realm or use kerberos://REALM@host")
	}
	p := &prober{addr: net.JoinHostPort(host, strconv.Itoa(port)), o: o}
	res := &model.KerberosResult{Realm: realm}

	principals := []string{o.Principal}
	if o.Principal == "" {
		principals = []string{"Administrator", "krbtgt"}
	}

	var base *reply
	var err error
	for _, pr := range principals {
		res.Principal = pr
		for attempt := 0; attempt < 2; attempt++ {
			msg, e := BuildASReq(pr, res.Realm, allIDs(), now)
			if e != nil {
				return nil, e
			}
			base, err = p.exchange(ctx, msg)
			if err != nil {
				return nil, fmt.Errorf("no Kerberos response: %w", err)
			}
			if base.err != nil && base.err.ErrorCode == errWrongRealm {
				if r := rawString(base.err.CRealm); r != "" && !strings.EqualFold(r, res.Realm) {
					res.Realm = strings.ToUpper(r)
					continue
				}
				if r := rawString(base.err.Realm); r != "" && !strings.EqualFold(r, res.Realm) {
					res.Realm = strings.ToUpper(r)
					continue
				}
			}
			break
		}
		if base.err == nil || base.err.ErrorCode != errCPrincipalUnknown {
			break
		}
	}
	res.Transport = p.transport
	if base.err != nil {
		st := base.err.STime.Add(time.Duration(base.err.Susec) * time.Microsecond)
		res.ServerTime = st.UTC().Format(time.RFC3339)
		res.ClockSkew = st.Sub(now).Round(time.Second).String()
	}
	t, f := true, false
	switch {
	case base.asRep:
		res.PrincipalStatus = "exists, no pre-authentication (AS-REP roastable)"
		res.PreauthRequired = &f
	case base.err.ErrorCode == errPreauthRequired:
		res.PrincipalStatus = "exists (pre-authentication required)"
		res.PreauthRequired = &t
	case base.err.ErrorCode == errCPrincipalUnknown:
		res.PrincipalStatus = "unknown principal"
	case base.err.ErrorCode == errClientRevoked:
		res.PrincipalStatus = "disabled or locked"
	case base.err.ErrorCode == errWrongRealm:
		res.Error = "wrong realm " + res.Realm + " (set --krb-realm)"
		return res, nil
	default:
		res.PrincipalStatus = errorName(base.err.ErrorCode)
	}
	if base.err != nil {
		for _, ei := range base.etypeInfo {
			res.PreauthEtypes = append(res.PreauthEtypes, EtypeName(ei.Etype))
			if s := rawString(ei.Salt); res.Salt == "" && s != "" {
				res.Salt = s
			}
		}
	}

	// Etype enumeration only says something for an existing principal.
	if res.PrincipalStatus == "unknown principal" {
		res.Error = "principal " + res.Principal + " not found; etype support could not be enumerated (set --krb-user)"
		return res, nil
	}
	for _, e := range Etypes {
		msg, err := BuildASReq(res.Principal, res.Realm, []int{e.ID}, now)
		if err != nil {
			continue
		}
		r, err := p.exchange(ctx, msg)
		ok := err == nil && (r.asRep || (r.err != nil && r.err.ErrorCode != errEtypeNoSupp && r.err.ErrorCode != errCPrincipalUnknown && r.err.ErrorCode != errWrongRealm))
		res.Etypes = append(res.Etypes, model.KerberosEtype{ID: e.ID, Name: e.Name, Supported: ok, Strength: e.Strength, Note: e.Note})
		if ctx.Err() != nil {
			break
		}
	}
	return res, nil
}

func errorName(c int) string {
	if n, ok := errorNames[c]; ok {
		return n
	}
	return "KRB error " + strconv.Itoa(c)
}
