package dnsscan

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type zoneKey struct {
	priv  *ecdsa.PrivateKey
	rdata []byte
	tag   uint16
}

func newKey(flags uint16) zoneKey {
	p, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rd := []byte{byte(flags >> 8), byte(flags), 3, 13}
	rd = append(rd, p.X.FillBytes(make([]byte, 32))...)
	rd = append(rd, p.Y.FillBytes(make([]byte, 32))...)
	return zoneKey{p, rd, KeyTag(rd)}
}

func mkRR(name string, typ uint16, data []byte) RR {
	return RR{Name: name, Type: typ, Class: ClassIN, TTL: 3600, Data: data, msg: data, off: 0}
}

// sign produces an RRSIG RR over rrset with key k.
func sign(t *testing.T, zone string, rrset []RR, k zoneKey, inception, expiration time.Time) RR {
	hdr := make([]byte, 18)
	binary.BigEndian.PutUint16(hdr, rrset[0].Type)
	hdr[2] = 13
	hdr[3] = byte(len(strings.Split(strings.TrimSuffix(rrset[0].Name, "."), ".")))
	binary.BigEndian.PutUint32(hdr[4:], 3600)
	binary.BigEndian.PutUint32(hdr[8:], uint32(expiration.Unix()))
	binary.BigEndian.PutUint32(hdr[12:], uint32(inception.Unix()))
	binary.BigEndian.PutUint16(hdr[16:], k.tag)
	header := append(hdr, CanonicalName(zone)...)
	data := signedData(header, rrset[0].Type, int(hdr[3]), 3600, rrset)
	d := sha256.Sum256(data)
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, d[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return mkRR(rrset[0].Name, TypeRRSIG, append(header, sig...))
}

func encodeRR(b *bytes.Buffer, rr RR) {
	encodeName(b, rr.Name)
	binary.Write(b, binary.BigEndian, rr.Type)
	binary.Write(b, binary.BigEndian, rr.Class)
	binary.Write(b, binary.BigEndian, rr.TTL)
	binary.Write(b, binary.BigEndian, uint16(len(rr.Data)))
	b.Write(rr.Data)
}

type answerFunc func(name string, qtype, qclass uint16, rd bool) (rcode int, ra bool, answer, ns []RR)

// fakeDNS serves UDP and TCP on the same port using answer.
func fakeDNS(t *testing.T, answer answerFunc) string { return fakeDNSWith(t, false, answer) }

// fakeDNSWith is fakeDNS that sets the AD (authenticated data) flag when ad
// is true, as a validating resolver does for signed answers.
func fakeDNSWith(t *testing.T, ad bool, answer answerFunc) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	l, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); l.Close() })
	respond := func(q []byte) []byte {
		name, off, err := readName(q, 12)
		if err != nil {
			return nil
		}
		qtype, qclass := binary.BigEndian.Uint16(q[off:]), binary.BigEndian.Uint16(q[off+2:])
		rd := q[2]&1 == 1
		if name != "." {
			name += "."
		}
		rcode, ra, an, ns := answer(strings.ToLower(name), qtype, qclass, rd)
		var b bytes.Buffer
		b.Write(q[:2])
		f := uint16(0x8000 | 0x0400 | uint16(rcode))
		if rd {
			f |= 0x0100
		}
		if ra {
			f |= 0x0080
		}
		if ad {
			f |= 0x0020
		}
		binary.Write(&b, binary.BigEndian, f)
		binary.Write(&b, binary.BigEndian, []uint16{1, uint16(len(an)), uint16(len(ns)), 1})
		b.Write(q[12 : off+4])
		for _, rr := range append(an, ns...) {
			encodeRR(&b, rr)
		}
		b.Write([]byte{0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0})
		return b.Bytes()
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r := respond(buf[:n]); r != nil {
				pc.WriteTo(r, addr)
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				io.ReadFull(c, q)
				r := respond(q)
				c.Write(append([]byte{byte(len(r) >> 8), byte(len(r))}, r...))
			}(c)
		}
	}()
	_ = port
	return pc.LocalAddr().String()
}

func soaRDATA(serial uint32) []byte {
	var b bytes.Buffer
	encodeName(&b, "ns1.example.test")
	encodeName(&b, "hostmaster.example.test")
	binary.Write(&b, binary.BigEndian, []uint32{serial, 3600, 600, 86400, 300})
	return b.Bytes()
}

func signedZone(t *testing.T, now time.Time, breakDS bool) answerFunc {
	zone := "example.test."
	ksk, zsk := newKey(257), newKey(256)
	keys := []RR{mkRR(zone, TypeDNSKEY, ksk.rdata), mkRR(zone, TypeDNSKEY, zsk.rdata)}
	keySig := sign(t, zone, keys, ksk, now.Add(-time.Hour), now.Add(20*24*time.Hour))
	soa := []RR{mkRR(zone, TypeSOA, soaRDATA(2026120101))}
	soaSig := sign(t, zone, soa, zsk, now.Add(-time.Hour), now.Add(2*24*time.Hour)) // expires soon
	digest := sha256.Sum256(append(CanonicalName(zone), ksk.rdata...))
	if breakDS {
		digest[0] ^= 0xff
	}
	ds := append([]byte{byte(ksk.tag >> 8), byte(ksk.tag), 13, 2}, digest[:]...)
	var nsData bytes.Buffer
	encodeName(&nsData, "ns1.example.test")
	nsec3 := append([]byte{1, 1, 0, 10, 2, 0xab, 0xcd, 20}, make([]byte, 20)...)
	return func(name string, qtype, qclass uint16, rd bool) (int, bool, []RR, []RR) {
		switch {
		case qclass == ClassCH:
			return 0, false, []RR{{Name: name, Type: TypeTXT, Class: ClassCH, Data: append([]byte{9}, "fake-9.18"...)}}, nil
		case name == "www.iana.org.":
			return 5, false, nil, nil // REFUSED: not a recursive server
		case name == zone && qtype == TypeDNSKEY:
			return 0, true, append(keys, keySig), nil
		case name == zone && qtype == TypeSOA:
			return 0, true, append(soa, soaSig), nil
		case name == zone && qtype == TypeDS:
			return 0, true, []RR{mkRR(zone, TypeDS, ds)}, nil
		case name == zone && qtype == TypeNS:
			return 0, true, []RR{mkRR(zone, TypeNS, nsData.Bytes())}, nil
		case name == ".":
			return 0, false, []RR{mkRR(".", TypeSOA, soaRDATA(1))}, nil
		case strings.HasSuffix(name, zone):
			return 3, true, nil, []RR{mkRR("hash."+zone, TypeNSEC3, nsec3)}
		}
		return 3, false, nil, nil
	}
}

func opts(addr string, now time.Time) Options {
	return Options{Timeout: 2 * time.Second, Resolver: addr, Now: now,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
		LookupHost: func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }}
}

func TestSecureZone(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	addr := fakeDNS(t, signedZone(t, now, false))
	r, err := CheckZone(context.Background(), "example.test", opts(addr, now))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Signed || !r.Secure || len(r.Keys) != 2 || len(r.DS) != 1 || !r.DS[0].Matches {
		t.Fatalf("%+v", r)
	}
	for _, s := range r.Signatures {
		if s.Valid == nil || !*s.Valid {
			t.Errorf("signature %+v", s)
		}
	}
	if r.Denial != "NSEC3" || r.NSEC3Iter != 10 || r.NSEC3Salt != "abcd" || !r.NSEC3OptOut {
		t.Errorf("denial %+v", r)
	}
	if len(r.Nameservers) != 1 || !r.Nameservers[0].UDP || !r.Nameservers[0].TCP || r.Nameservers[0].Serial != 2026120101 || r.Nameservers[0].Recursion {
		t.Errorf("nameservers %+v", r.Nameservers)
	}
}

func TestBrokenDS(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	addr := fakeDNS(t, signedZone(t, now, true))
	r, err := CheckZone(context.Background(), "example.test", opts(addr, now))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Signed || r.Secure || r.DS[0].Matches {
		t.Fatalf("broken DS should not validate: %+v", r)
	}
	// Signatures checked against a clock past expiry are not secure either.
	r, _ = CheckZone(context.Background(), "example.test", opts(addr, now.Add(30*24*time.Hour)))
	if r.Secure {
		t.Fatal("expired signatures should not be secure")
	}
}

func TestServer(t *testing.T) {
	now := time.Now()
	addr := fakeDNS(t, signedZone(t, now, false))
	host, port, _ := net.SplitHostPort(addr)
	var p int
	for _, c := range port {
		p = p*10 + int(c-'0')
	}
	r, err := CheckServer(context.Background(), host, p, Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !r.UDP || !r.TCP || !r.EDNS || r.Recursive || r.Version != "fake-9.18" {
		t.Fatalf("%+v", r)
	}
}

func TestKeyTag(t *testing.T) {
	// RFC 4034 style check: tag is stable and depends on the RDATA.
	a, b := newKey(257), newKey(257)
	if a.tag == b.tag && bytes.Equal(a.rdata, b.rdata) {
		t.Fatal("distinct keys")
	}
	if KeyTag(a.rdata) != a.tag {
		t.Fatal("unstable tag")
	}
}
