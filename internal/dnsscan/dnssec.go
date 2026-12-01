// Package dnsscan checks DNS servers (UDP/TCP, recursion, open resolvers,
// DNSSEC validation, version disclosure) and DNSSEC-signed zones: the
// DS → DNSKEY → RRSIG chain is verified cryptographically, signature
// validity periods are checked like certificate expiry, and algorithms,
// key sizes and NSEC/NSEC3 parameters are rated (RFC 8624, RFC 9276).
package dnsscan

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// AlgInfo describes a DNSSEC algorithm number (RFC 8624 guidance).
type AlgInfo struct {
	Name     string
	Strength string // strong / acceptable / weak / insecure
	Note     string
}

// Algorithms maps DNSSEC algorithm numbers.
var Algorithms = map[int]AlgInfo{
	1:  {"RSAMD5", "insecure", "RFC 8624: MUST NOT be used"},
	3:  {"DSA", "insecure", "RFC 8624: MUST NOT be used"},
	5:  {"RSASHA1", "weak", "SHA-1; RFC 8624: NOT RECOMMENDED"},
	6:  {"DSA-NSEC3-SHA1", "insecure", "RFC 8624: MUST NOT be used"},
	7:  {"RSASHA1-NSEC3-SHA1", "weak", "SHA-1; RFC 8624: NOT RECOMMENDED"},
	8:  {"RSASHA256", "acceptable", ""},
	10: {"RSASHA512", "acceptable", "RFC 8624: NOT RECOMMENDED for signing"},
	12: {"ECC-GOST", "insecure", "RFC 8624: MUST NOT be used"},
	13: {"ECDSAP256SHA256", "strong", "RFC 8624: MUST implement; recommended"},
	14: {"ECDSAP384SHA384", "strong", ""},
	15: {"ED25519", "strong", "RFC 8624: RECOMMENDED"},
	16: {"ED448", "strong", ""},
}

// AlgName names a DNSSEC algorithm.
func AlgName(a int) string {
	if i, ok := Algorithms[a]; ok {
		return i.Name
	}
	return fmt.Sprintf("algorithm %d", a)
}

var digestNames = map[int]string{1: "SHA-1", 2: "SHA-256", 3: "GOST R 34.11-94", 4: "SHA-384"}

// KeyTag computes the RFC 4034 Appendix B key tag of DNSKEY RDATA.
func KeyTag(rdata []byte) uint16 {
	var ac uint32
	for i, b := range rdata {
		if i&1 == 1 {
			ac += uint32(b)
		} else {
			ac += uint32(b) << 8
		}
	}
	ac += ac >> 16 & 0xffff
	return uint16(ac & 0xffff)
}

type dnskey struct {
	model.DNSKey
	rdata []byte
	pub   crypto.PublicKey
}

func parseDNSKEY(rr RR) (dnskey, error) {
	d := rr.Data
	if len(d) < 4 {
		return dnskey{}, errors.New("short DNSKEY")
	}
	k := dnskey{rdata: d}
	k.Flags = binary.BigEndian.Uint16(d)
	k.Algorithm = int(d[3])
	k.AlgName = AlgName(k.Algorithm)
	k.Tag = KeyTag(d)
	k.Role = "ZSK"
	if k.Flags&1 == 1 {
		k.Role = "KSK"
	}
	k.Quantum = model.QuantumVulnerable
	k.Strength = Algorithms[k.Algorithm].Strength
	if k.Strength == "" {
		k.Strength = "unknown"
	}
	key := d[4:]
	switch k.Algorithm {
	case 5, 7, 8, 10:
		if len(key) < 3 {
			return k, errors.New("short RSA key")
		}
		el := int(key[0])
		o := 1
		if el == 0 {
			el = int(binary.BigEndian.Uint16(key[1:]))
			o = 3
		}
		if o+el > len(key) {
			return k, errors.New("bad RSA exponent length")
		}
		e := new(big.Int).SetBytes(key[o : o+el])
		n := new(big.Int).SetBytes(key[o+el:])
		k.Bits = n.BitLen()
		if e.IsInt64() {
			k.pub = &rsa.PublicKey{N: n, E: int(e.Int64())}
		}
		switch {
		case k.Bits < 1024:
			k.Strength = "insecure"
		case k.Bits < 2048 && k.Strength != "insecure":
			k.Strength = "weak"
		}
	case 13, 14:
		curve, size := elliptic.P256(), 32
		if k.Algorithm == 14 {
			curve, size = elliptic.P384(), 48
		}
		k.Bits = size * 8
		if len(key) == 2*size {
			k.pub = &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(key[:size]), Y: new(big.Int).SetBytes(key[size:])}
		}
	case 15:
		k.Bits = 256
		if len(key) == ed25519.PublicKeySize {
			k.pub = ed25519.PublicKey(key)
		}
	case 16:
		k.Bits = 456
	default:
		k.Bits = len(key) * 8
	}
	return k, nil
}

type rrsig struct {
	model.DNSSig
	typeCovered uint16
	labels      int
	origTTL     uint32
	signer      string
	signature   []byte
	header      []byte // RDATA without the signature, with canonical signer name
}

func parseRRSIG(rr RR) (rrsig, error) {
	d := rr.Data
	if len(d) < 18 {
		return rrsig{}, errors.New("short RRSIG")
	}
	s := rrsig{typeCovered: binary.BigEndian.Uint16(d), labels: int(d[3]), origTTL: binary.BigEndian.Uint32(d[4:])}
	s.Covers = TypeName(s.typeCovered)
	s.Algorithm = int(d[2])
	s.Expiration = time.Unix(int64(binary.BigEndian.Uint32(d[8:])), 0).UTC()
	s.Inception = time.Unix(int64(binary.BigEndian.Uint32(d[12:])), 0).UTC()
	s.Tag = binary.BigEndian.Uint16(d[16:])
	signer, end, err := rr.nameAt(18)
	if err != nil {
		return s, err
	}
	s.signer = signer
	s.signature = d[end:]
	s.header = append(append([]byte{}, d[:18]...), CanonicalName(signer)...)
	return s, nil
}

// verify checks sig over rrset with key.
func verify(sig rrsig, rrset []RR, key dnskey) error {
	if key.pub == nil {
		return fmt.Errorf("cannot verify %s signatures", AlgName(key.Algorithm))
	}
	data := signedData(sig.header, sig.typeCovered, sig.labels, sig.origTTL, rrset)
	switch pub := key.pub.(type) {
	case *rsa.PublicKey:
		var h crypto.Hash
		switch key.Algorithm {
		case 5, 7:
			h = crypto.SHA1
		case 8:
			h = crypto.SHA256
		case 10:
			h = crypto.SHA512
		}
		hh := h.New()
		hh.Write(data)
		return rsa.VerifyPKCS1v15(pub, h, hh.Sum(nil), sig.signature)
	case *ecdsa.PublicKey:
		var digest []byte
		if key.Algorithm == 13 {
			d := sha256.Sum256(data)
			digest = d[:]
		} else {
			d := sha512.Sum384(data)
			digest = d[:]
		}
		n := len(sig.signature) / 2
		r, s := new(big.Int).SetBytes(sig.signature[:n]), new(big.Int).SetBytes(sig.signature[n:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return errors.New("ECDSA signature invalid")
		}
		return nil
	case ed25519.PublicKey:
		if !ed25519.Verify(pub, data, sig.signature) {
			return errors.New("Ed25519 signature invalid")
		}
		return nil
	}
	return errors.New("unsupported key")
}

// signedData builds the data an RRSIG signs: its RDATA header followed by
// the canonical RRset (RFC 4034 §3.1.8.1, §6.3).
func signedData(header []byte, typeCovered uint16, labelCount int, origTTL uint32, rrset []RR) []byte {
	type canon struct{ owner, rdata []byte }
	var rrs []canon
	for _, rr := range rrset {
		owner := rr.Name
		labels := strings.Split(strings.TrimSuffix(owner, "."), ".")
		if owner != "." && len(labels) > labelCount { // wildcard expansion
			owner = "*." + strings.Join(labels[len(labels)-labelCount:], ".")
		}
		rrs = append(rrs, canon{CanonicalName(owner), rr.canonicalRDATA()})
	}
	sort.Slice(rrs, func(i, j int) bool { return bytes.Compare(rrs[i].rdata, rrs[j].rdata) < 0 })
	var buf bytes.Buffer
	buf.Write(header)
	var prev []byte
	for _, r := range rrs {
		if prev != nil && bytes.Equal(prev, r.rdata) {
			continue
		}
		prev = r.rdata
		buf.Write(r.owner)
		binary.Write(&buf, binary.BigEndian, typeCovered)
		binary.Write(&buf, binary.BigEndian, uint16(ClassIN))
		binary.Write(&buf, binary.BigEndian, origTTL)
		binary.Write(&buf, binary.BigEndian, uint16(len(r.rdata)))
		buf.Write(r.rdata)
	}
	return buf.Bytes()
}

// dsDigest computes the DS digest of a DNSKEY.
func dsDigest(owner string, key dnskey, digestType int) ([]byte, bool) {
	data := append(CanonicalName(owner), key.rdata...)
	switch digestType {
	case 1:
		s := sha1.Sum(data)
		return s[:], true
	case 2:
		s := sha256.Sum256(data)
		return s[:], true
	case 4:
		s := sha512.Sum384(data)
		return s[:], true
	}
	return nil, false
}

// Options configure DNS checks.
type Options struct {
	Timeout time.Duration
	// Resolver is host:port of the recursive resolver used for zone
	// checks (default: first nameserver of /etc/resolv.conf).
	Resolver string
	Now      time.Time
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	// LookupHost resolves nameserver names (defaults to net.LookupHost).
	LookupHost func(ctx context.Context, host string) ([]string, error)
}

func (o Options) now() time.Time {
	if o.Now.IsZero() {
		return time.Now()
	}
	return o.Now
}

// SystemResolver returns the first nameserver from /etc/resolv.conf.
func SystemResolver() string {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) >= 2 && f[0] == "nameserver" {
				return net.JoinHostPort(f[1], "53")
			}
		}
	}
	return "127.0.0.1:53"
}

func (o Options) q(server, name string, t uint16) Query {
	return Query{Name: name, Type: t, Class: ClassIN, RD: true, DO: true, CD: true, Server: server, Timeout: o.Timeout, Dial: o.Dial}
}

// CheckZone runs the DNSSEC checks for zone.
func CheckZone(ctx context.Context, zone string, o Options) (*model.DNSResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	zone = strings.TrimSuffix(strings.ToLower(zone), ".")
	if o.Resolver == "" {
		o.Resolver = SystemResolver()
	}
	res := &model.DNSResult{Zone: zone, Resolver: o.Resolver}
	fq := zone + "."

	keyMsg, err := Exchange(ctx, o.q(o.Resolver, fq, TypeDNSKEY))
	if err != nil {
		return nil, fmt.Errorf("resolver %s: %w", o.Resolver, err)
	}
	if keyMsg.Rcode == 3 {
		return nil, fmt.Errorf("zone %s does not exist (NXDOMAIN)", zone)
	}
	var keys []dnskey
	var keyRRs []RR
	var keySigs []rrsig
	for _, rr := range keyMsg.Answer {
		switch rr.Type {
		case TypeDNSKEY:
			if k, err := parseDNSKEY(rr); err == nil {
				keys = append(keys, k)
				keyRRs = append(keyRRs, rr)
			}
		case TypeRRSIG:
			if s, err := parseRRSIG(rr); err == nil && s.typeCovered == TypeDNSKEY {
				keySigs = append(keySigs, s)
			}
		}
	}
	for _, k := range keys {
		res.Keys = append(res.Keys, k.DNSKey)
	}
	res.Signed = len(keys) > 0

	// DS at the parent.
	dsMsg, err := Exchange(ctx, o.q(o.Resolver, fq, TypeDS))
	var dsSigs []rrsig
	if err == nil {
		for _, rr := range dsMsg.Answer {
			switch rr.Type {
			case TypeDS:
				if len(rr.Data) < 4 {
					continue
				}
				ds := model.DNSDS{Tag: binary.BigEndian.Uint16(rr.Data), Algorithm: int(rr.Data[2]), DigestType: int(rr.Data[3])}
				ds.DigestName = digestNames[ds.DigestType]
				if ds.DigestName == "" {
					ds.DigestName = fmt.Sprintf("type %d", ds.DigestType)
				}
				for _, k := range keys {
					if k.Tag != ds.Tag || k.Algorithm != ds.Algorithm {
						continue
					}
					if d, ok := dsDigest(fq, k, ds.DigestType); ok && bytes.Equal(d, rr.Data[4:]) {
						ds.Matches = true
					}
				}
				res.DS = append(res.DS, ds)
			case TypeRRSIG:
				if s, err := parseRRSIG(rr); err == nil && s.typeCovered == TypeDS {
					dsSigs = append(dsSigs, s)
				}
			}
		}
	}

	// SOA and its signature.
	soaMsg, err := Exchange(ctx, o.q(o.Resolver, fq, TypeSOA))
	var soaRRs []RR
	var soaSigs []rrsig
	if err == nil {
		for _, rr := range soaMsg.Answer {
			switch rr.Type {
			case TypeSOA:
				soaRRs = append(soaRRs, rr)
			case TypeRRSIG:
				if s, err := parseRRSIG(rr); err == nil && s.typeCovered == TypeSOA {
					soaSigs = append(soaSigs, s)
				}
			}
		}
	}

	if len(soaRRs) == 0 {
		// Every zone apex has an SOA; a resolver that returns none is
		// filtering (e.g. a DNS proxy that only answers A/AAAA) or the name
		// is not a zone apex. Either way the DNSSEC verdict would be wrong.
		return nil, fmt.Errorf("resolver %s returned no SOA for %s: not a zone apex, or the resolver filters DNS record types (try --resolver)", o.Resolver, zone)
	}

	now := o.now()
	keyByTag := map[uint16][]dnskey{}
	for _, k := range keys {
		keyByTag[k.Tag] = append(keyByTag[k.Tag], k)
	}
	check := func(sigs []rrsig, rrset []RR, verifyIt bool) (anyValid bool) {
		for _, s := range sigs {
			s.DaysLeft = int(s.Expiration.Sub(now).Hours() / 24)
			if verifyIt {
				var lastErr error = errors.New("no DNSKEY with this key tag")
				for _, k := range keyByTag[s.Tag] {
					if k.Algorithm != s.Algorithm {
						continue
					}
					if lastErr = verify(s, rrset, k); lastErr == nil {
						break
					}
				}
				ok := lastErr == nil
				s.Valid = &ok
				if !ok {
					s.Error = lastErr.Error()
				}
				if ok && !now.After(s.Expiration) && !now.Before(s.Inception) {
					anyValid = true
				}
			}
			res.Signatures = append(res.Signatures, s.DNSSig)
		}
		return
	}
	keysOK := check(keySigs, keyRRs, true)
	soaOK := check(soaSigs, soaRRs, true)
	check(dsSigs, nil, false) // signed by the parent's keys: validity period only

	dsOK := false
	for _, d := range res.DS {
		if d.Matches {
			dsOK = true
		}
	}
	res.Secure = res.Signed && dsOK && keysOK && soaOK

	// Authenticated denial of existence.
	if res.Signed {
		var rnd [6]byte
		rand.Read(rnd[:])
		nx, err := Exchange(ctx, o.q(o.Resolver, "qcc-"+hex.EncodeToString(rnd[:])+"."+fq, TypeA))
		if err == nil {
			for _, rr := range nx.Ns {
				switch rr.Type {
				case TypeNSEC:
					res.Denial = "NSEC"
				case TypeNSEC3:
					res.Denial = "NSEC3"
					if len(rr.Data) >= 5 {
						res.NSEC3OptOut = rr.Data[1]&1 == 1
						res.NSEC3Iter = int(binary.BigEndian.Uint16(rr.Data[2:]))
						sl := int(rr.Data[4])
						if 5+sl <= len(rr.Data) {
							res.NSEC3Salt = hex.EncodeToString(rr.Data[5 : 5+sl])
						}
					}
				}
			}
		}
	}

	// Nameservers: reachability over UDP and TCP, SOA serials, recursion.
	nsMsg, err := Exchange(ctx, o.q(o.Resolver, fq, TypeNS))
	if err == nil {
		var names []string
		for _, rr := range nsMsg.Answer {
			if rr.Type == TypeNS {
				names = append(names, strings.TrimSuffix(rr.NSName(), "."))
			}
		}
		sort.Strings(names)
		lookup := o.LookupHost
		if lookup == nil {
			lookup = net.DefaultResolver.LookupHost
		}
		for _, n := range names {
			ns := model.DNSNameserver{Name: n}
			addrs, err := lookup(ctx, n)
			if err != nil || len(addrs) == 0 {
				ns.Error = "cannot resolve nameserver"
				res.Nameservers = append(res.Nameservers, ns)
				continue
			}
			ns.IP = addrs[0]
			srv := net.JoinHostPort(ns.IP, "53")
			qq := Query{Name: fq, Type: TypeSOA, Server: srv, Timeout: o.Timeout, Dial: o.Dial, DisableTCPRetry: true}
			if m, err := Exchange(ctx, qq); err == nil {
				ns.UDP = true
				for _, rr := range m.Answer {
					if rr.Type == TypeSOA {
						ns.Serial, _ = rr.SOASerial()
					}
				}
			} else {
				ns.Error = "UDP: " + err.Error()
			}
			qq.TCP = true
			if _, err := Exchange(ctx, qq); err == nil {
				ns.TCP = true
			} else if ns.Error == "" {
				ns.Error = "TCP: " + err.Error()
			}
			ns.Recursion = recurses(ctx, srv, o)
			res.Nameservers = append(res.Nameservers, ns)
		}
	}
	return res, nil
}

// recurses reports whether server answers a recursive query for a name it
// is unlikely to be authoritative for.
func recurses(ctx context.Context, server string, o Options) bool {
	m, err := Exchange(ctx, Query{Name: "www.iana.org.", Type: TypeA, RD: true, Server: server, Timeout: o.Timeout, Dial: o.Dial})
	return err == nil && m.RA && m.Rcode == 0 && len(m.Answer) > 0
}

// CheckServer runs DNS server checks against host:port.
func CheckServer(ctx context.Context, host string, port int, o Options) (*model.DNSResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	srv := net.JoinHostPort(host, fmt.Sprint(port))
	res := &model.DNSResult{}
	q := Query{Name: ".", Type: TypeSOA, Server: srv, Timeout: o.Timeout, Dial: o.Dial, DisableTCPRetry: true}
	m, errU := Exchange(ctx, q)
	if errU == nil {
		res.UDP, res.EDNS = true, m.EDNS
	}
	q.TCP = true
	if m2, err := Exchange(ctx, q); err == nil {
		res.TCP = true
		res.EDNS = res.EDNS || m2.EDNS
	}
	if !res.UDP && !res.TCP {
		return nil, fmt.Errorf("no DNS response over UDP or TCP: %v", errU)
	}
	if v, err := Exchange(ctx, Query{Name: "version.bind.", Type: TypeTXT, Class: ClassCH, Server: srv, Timeout: o.Timeout, Dial: o.Dial}); err == nil && v.Rcode == 0 {
		for _, rr := range v.Answer {
			if rr.Type == TypeTXT {
				res.Version = rr.TXT()
			}
		}
	}
	res.Recursive = recurses(ctx, srv, o)
	if res.Recursive {
		ip := net.ParseIP(host)
		res.OpenResolver = ip == nil || !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast())
		// dnssec-failed.org is deliberately mis-signed: a validating
		// resolver must answer SERVFAIL.
		if bad, err := Exchange(ctx, Query{Name: "dnssec-failed.org.", Type: TypeA, RD: true, DO: true, Server: srv, Timeout: o.Timeout, Dial: o.Dial}); err == nil {
			v := bad.Rcode == 2
			res.Validates = &v
		}
	}
	return res, nil
}
