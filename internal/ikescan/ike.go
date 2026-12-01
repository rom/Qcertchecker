// Package ikescan probes IKE/IPsec responders over UDP (500, or 4500 with
// the RFC 3948 non-ESP marker). It enumerates which IKEv2 transforms
// (encryption, PRF, integrity, key exchange, RFC 9370 additional key
// exchanges such as ML-KEM) the responder accepts, by sending IKE_SA_INIT
// requests and reading the SA, NO_PROPOSAL_CHOSEN or INVALID_KE_PAYLOAD
// answers. It also detects legacy IKEv1 Main Mode and Aggressive Mode with
// pre-shared keys. No IKE SA is ever completed.
package ikescan

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// Options configure a scan.
type Options struct {
	Timeout time.Duration
	// Dial overrides UDP dialing (tests).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Quick limits the scan to the default proposal and IKEv1 detection.
	Quick bool
}

// Transform types (RFC 7296 §3.3.2, RFC 9370).
const (
	ttEncr  = 1
	ttPRF   = 2
	ttInteg = 3
	ttKE    = 4
	ttADDKE = 6 // Additional Key Exchange 1
)

// Payload types.
const (
	plNone   = 0
	plSA     = 33
	plKE     = 34
	plCERTRQ = 38
	plNonce  = 40
	plNotify = 41
	plVendor = 43
)

// Notify types.
const (
	ntNoProposal    = 14
	ntInvalidKE     = 17
	ntInvalidSyntax = 7
	ntCookie        = 16390
	ntFragSupported = 16430
	ntSigHashAlgs   = 16431
	ntIntermediate  = 16438
)

type alg struct {
	id     int
	keyLen int
	name   string
	str    string // strength
	q      model.Quantum
	aead   bool
	note   string
}

var encAlgs = []alg{
	{id: 20, keyLen: 256, name: "AES-GCM-16 256", str: "strong", aead: true},
	{id: 20, keyLen: 128, name: "AES-GCM-16 128", str: "strong", aead: true},
	{id: 28, name: "ChaCha20-Poly1305", str: "strong", aead: true},
	{id: 12, keyLen: 256, name: "AES-CBC 256", str: "strong"},
	{id: 12, keyLen: 128, name: "AES-CBC 128", str: "acceptable"},
	{id: 13, keyLen: 128, name: "AES-CTR 128", str: "acceptable"},
	{id: 3, name: "3DES", str: "weak", note: "64-bit block cipher (Sweet32)"},
	{id: 2, name: "DES", str: "insecure", note: "56-bit key"},
	{id: 11, name: "NULL", str: "insecure", note: "no encryption"},
}

var prfAlgs = []alg{
	{id: 7, name: "PRF HMAC-SHA2-512", str: "strong"},
	{id: 6, name: "PRF HMAC-SHA2-384", str: "strong"},
	{id: 5, name: "PRF HMAC-SHA2-256", str: "strong"},
	{id: 2, name: "PRF HMAC-SHA1", str: "weak", note: "SHA-1"},
	{id: 1, name: "PRF HMAC-MD5", str: "insecure", note: "MD5"},
}

var integAlgs = []alg{
	{id: 14, name: "HMAC-SHA2-512-256", str: "strong"},
	{id: 13, name: "HMAC-SHA2-384-192", str: "strong"},
	{id: 12, name: "HMAC-SHA2-256-128", str: "strong"},
	{id: 2, name: "HMAC-SHA1-96", str: "weak", note: "SHA-1"},
	{id: 1, name: "HMAC-MD5-96", str: "insecure", note: "MD5"},
}

var keAlgs = []alg{
	{id: 31, name: "Curve25519", str: "strong", q: model.QuantumVulnerable},
	{id: 32, name: "Curve448", str: "strong", q: model.QuantumVulnerable},
	{id: 19, name: "ECP-256 (P-256)", str: "strong", q: model.QuantumVulnerable},
	{id: 20, name: "ECP-384 (P-384)", str: "strong", q: model.QuantumVulnerable},
	{id: 21, name: "ECP-521 (P-521)", str: "strong", q: model.QuantumVulnerable},
	{id: 28, name: "brainpoolP256r1", str: "strong", q: model.QuantumVulnerable},
	{id: 29, name: "brainpoolP384r1", str: "strong", q: model.QuantumVulnerable},
	{id: 30, name: "brainpoolP512r1", str: "strong", q: model.QuantumVulnerable},
	{id: 14, name: "MODP-2048", str: "acceptable", q: model.QuantumVulnerable},
	{id: 15, name: "MODP-3072", str: "strong", q: model.QuantumVulnerable},
	{id: 16, name: "MODP-4096", str: "strong", q: model.QuantumVulnerable},
	{id: 17, name: "MODP-6144", str: "strong", q: model.QuantumVulnerable},
	{id: 18, name: "MODP-8192", str: "strong", q: model.QuantumVulnerable},
	{id: 5, name: "MODP-1536", str: "weak", q: model.QuantumVulnerable, note: "below 2048 bits"},
	{id: 2, name: "MODP-1024", str: "insecure", q: model.QuantumVulnerable, note: "1024-bit (Logjam-class)"},
	{id: 1, name: "MODP-768", str: "insecure", q: model.QuantumVulnerable, note: "768-bit"},
	{id: 22, name: "MODP-1024 with 160-bit subgroup", str: "insecure", q: model.QuantumVulnerable, note: "RFC 8247: MUST NOT"},
	{id: 23, name: "MODP-2048 with 224-bit subgroup", str: "weak", q: model.QuantumVulnerable, note: "RFC 8247: SHOULD NOT"},
	{id: 24, name: "MODP-2048 with 256-bit subgroup", str: "weak", q: model.QuantumVulnerable, note: "RFC 8247: SHOULD NOT"},
}

// ML-KEM transform IDs in the Key Exchange Method registry, used as RFC
// 9370 additional key exchanges (draft-ietf-ipsecme-ikev2-mlkem).
var addKEAlgs = []alg{
	{id: 37, name: "ML-KEM-1024", str: "strong", q: model.QuantumSafe},
	{id: 36, name: "ML-KEM-768", str: "strong", q: model.QuantumSafe},
	{id: 35, name: "ML-KEM-512", str: "strong", q: model.QuantumSafe},
}

// AlgName returns the name of a key exchange method ID.
func AlgName(id int) string {
	for _, a := range append(append([]alg{}, keAlgs...), addKEAlgs...) {
		if a.id == id {
			return a.name
		}
	}
	return "group " + strconv.Itoa(id)
}

type transform struct {
	typ, id, keyLen int
}

type proposal []transform

// ---------------------------------------------------------------------------
// Wire encoding

func be16(b *bytes.Buffer, v int) { b.WriteByte(byte(v >> 8)); b.WriteByte(byte(v)) }

func encodeProposals(props []proposal) []byte {
	var sa bytes.Buffer
	for pi, p := range props {
		var tr bytes.Buffer
		for ti, t := range p {
			var attr []byte
			if t.keyLen > 0 {
				attr = []byte{0x80, 0x0e, byte(t.keyLen >> 8), byte(t.keyLen)}
			}
			last := byte(3)
			if ti == len(p)-1 {
				last = 0
			}
			tr.Write([]byte{last, 0})
			be16(&tr, 8+len(attr))
			tr.Write([]byte{byte(t.typ), 0})
			be16(&tr, t.id)
			tr.Write(attr)
		}
		more := byte(2)
		if pi == len(props)-1 {
			more = 0
		}
		sa.Write([]byte{more, 0})
		be16(&sa, 8+tr.Len())
		sa.Write([]byte{byte(pi + 1), 1, 0, byte(len(p))})
		sa.Write(tr.Bytes())
	}
	return sa.Bytes()
}

type payload struct {
	typ  byte
	body []byte
}

func encodeMessage(spi []byte, exch, flags byte, version byte, payloads []payload) []byte {
	var body bytes.Buffer
	for i, p := range payloads {
		next := byte(plNone)
		if i+1 < len(payloads) {
			next = payloads[i+1].typ
		}
		body.Write([]byte{next, 0})
		be16(&body, 4+len(p.body))
		body.Write(p.body)
	}
	var m bytes.Buffer
	m.Write(spi)
	m.Write(make([]byte, 8))
	first := byte(plNone)
	if len(payloads) > 0 {
		first = payloads[0].typ
	}
	m.Write([]byte{first, version, exch, flags, 0, 0, 0, 0})
	binary.Write(&m, binary.BigEndian, uint32(28+body.Len()))
	m.Write(body.Bytes())
	return m.Bytes()
}

func notify(typ int, data []byte) payload {
	b := []byte{0, 0, byte(typ >> 8), byte(typ)}
	return payload{plNotify, append(b, data...)}
}

// keData returns a valid public value for the groups we can compute and a
// random value of the right length otherwise.
func keData(group int) []byte {
	var c ecdh.Curve
	switch group {
	case 19:
		c = ecdh.P256()
	case 20:
		c = ecdh.P384()
	case 21:
		c = ecdh.P521()
	case 31:
		c = ecdh.X25519()
	}
	if c != nil {
		k, _ := c.GenerateKey(rand.Reader)
		pub := k.PublicKey().Bytes()
		if group != 31 {
			pub = pub[1:] // RFC 5903: x || y without the 0x04 prefix
		}
		return pub
	}
	n := map[int]int{1: 96, 2: 128, 5: 192, 14: 256, 15: 384, 16: 512, 17: 768, 18: 1024, 22: 128, 23: 256, 24: 256, 32: 56}[group]
	if n == 0 {
		n = 64
	}
	b := make([]byte, n)
	rand.Read(b)
	b[0] &= 0x7f
	return b
}

// ---------------------------------------------------------------------------
// Responses

type response struct {
	isV2       bool
	chosen     []transform
	notifies   map[int][]byte
	certReqs   int
	vendorIDs  [][]byte
	hasHash    bool // IKEv1 aggressive-mode HASH payload
	v1Chosen   map[int]int
	errorCount int
}

func parseResponse(b []byte) (*response, error) {
	if len(b) < 28 {
		return nil, errors.New("short IKE message")
	}
	r := &response{notifies: map[int][]byte{}}
	next := int(b[16])
	version := b[17]
	r.isV2 = version>>4 == 2
	p := b[28:]
	for next != plNone && len(p) >= 4 {
		l := int(binary.BigEndian.Uint16(p[2:]))
		if l < 4 || l > len(p) {
			break
		}
		body := p[4:l]
		cur := next
		next = int(p[0])
		p = p[l:]
		if r.isV2 {
			switch cur {
			case plSA:
				r.chosen = parseV2SA(body)
			case plNotify:
				if len(body) >= 4 {
					spiSize := int(body[1])
					t := int(binary.BigEndian.Uint16(body[2:]))
					if 4+spiSize <= len(body) {
						r.notifies[t] = body[4+spiSize:]
					}
				}
			case plCERTRQ:
				if len(body) > 1 {
					r.certReqs += (len(body) - 1) / 20
				}
			case plVendor:
				r.vendorIDs = append(r.vendorIDs, body)
			}
			continue
		}
		// IKEv1 payload numbers.
		switch cur {
		case 1: // SA
			r.v1Chosen = parseV1SA(body)
		case 8: // HASH
			r.hasHash = true
		case 11: // Notification
			if len(body) >= 8 {
				r.notifies[int(binary.BigEndian.Uint16(body[6:]))] = nil
			}
		case 13: // Vendor ID
			r.vendorIDs = append(r.vendorIDs, body)
		}
	}
	return r, nil
}

func parseV2SA(b []byte) []transform {
	var out []transform
	if len(b) < 8 {
		return nil
	}
	pl := int(binary.BigEndian.Uint16(b[2:]))
	if pl > len(b) {
		pl = len(b)
	}
	spi := int(b[6])
	t := b[8+spi : pl]
	for len(t) >= 8 {
		l := int(binary.BigEndian.Uint16(t[2:]))
		if l < 8 || l > len(t) {
			break
		}
		tr := transform{typ: int(t[4]), id: int(binary.BigEndian.Uint16(t[6:]))}
		attrs := t[8:l]
		if len(attrs) >= 4 && attrs[0] == 0x80 && attrs[1] == 0x0e {
			tr.keyLen = int(binary.BigEndian.Uint16(attrs[2:]))
		}
		out = append(out, tr)
		t = t[l:]
	}
	return out
}

func parseV1SA(b []byte) map[int]int {
	// DOI(4) situation(4) then proposal payload (generic hdr 4 + 4) then transform.
	if len(b) < 8+8+8 {
		return nil
	}
	prop := b[8:]
	tr := prop[8:]
	if len(tr) < 8 {
		return nil
	}
	l := int(binary.BigEndian.Uint16(tr[2:]))
	if l > len(tr) {
		l = len(tr)
	}
	attrs := tr[8:l]
	out := map[int]int{}
	for len(attrs) >= 4 {
		typ := int(binary.BigEndian.Uint16(attrs) & 0x7fff)
		if attrs[0]&0x80 != 0 {
			out[typ] = int(binary.BigEndian.Uint16(attrs[2:]))
			attrs = attrs[4:]
			continue
		}
		vl := int(binary.BigEndian.Uint16(attrs[2:]))
		if 4+vl > len(attrs) {
			break
		}
		v := 0
		for _, x := range attrs[4 : 4+vl] {
			v = v<<8 | int(x)
		}
		out[typ] = v
		attrs = attrs[4+vl:]
	}
	return out
}

// ---------------------------------------------------------------------------
// Transport

type prober struct {
	addr string
	natt bool
	o    Options
}

var errNoResponse = errors.New("no response")

func (p *prober) exchange(ctx context.Context, msg []byte) (*response, error) {
	wait := p.o.Timeout
	if wait > 3*time.Second {
		wait = 3 * time.Second
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var c net.Conn
		var err error
		if p.o.Dial != nil {
			c, err = p.o.Dial(ctx, "udp", p.addr)
		} else {
			var d net.Dialer
			c, err = d.DialContext(ctx, "udp", p.addr)
		}
		if err != nil {
			return nil, err
		}
		out := msg
		if p.natt {
			out = append([]byte{0, 0, 0, 0}, msg...)
		}
		c.SetDeadline(time.Now().Add(wait))
		if _, err := c.Write(out); err != nil {
			c.Close()
			return nil, err
		}
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		c.Close()
		if err != nil {
			continue
		}
		in := buf[:n]
		if p.natt {
			if len(in) < 4 || !bytes.Equal(in[:4], []byte{0, 0, 0, 0}) {
				continue
			}
			in = in[4:]
		}
		if len(in) < 28 || !bytes.Equal(in[:8], msg[:8]) {
			continue
		}
		return parseResponse(in)
	}
	return nil, errNoResponse
}

func spi() []byte {
	b := make([]byte, 8)
	rand.Read(b)
	return b
}

// initV2 sends IKE_SA_INIT with the given proposals and KE group, following
// one COOKIE challenge.
func (p *prober) initV2(ctx context.Context, props []proposal, keGroup int, res *model.IKEResult) (*response, error) {
	nonce := make([]byte, 32)
	rand.Read(nonce)
	ke := append([]byte{byte(keGroup >> 8), byte(keGroup), 0, 0}, keData(keGroup)...)
	base := []payload{{plSA, encodeProposals(props)}, {plKE, ke}, {plNonce, nonce},
		notify(ntFragSupported, nil), notify(ntSigHashAlgs, []byte{0, 2, 0, 3, 0, 4, 0, 5}), notify(ntIntermediate, nil)}
	s := spi()
	r, err := p.exchange(ctx, encodeMessage(s, 34, 0x08, 0x20, base))
	if err == nil {
		if c, ok := r.notifies[ntCookie]; ok {
			res.CookieRequired = true
			r, err = p.exchange(ctx, encodeMessage(s, 34, 0x08, 0x20, append([]payload{notify(ntCookie, c)}, base...)))
		}
	}
	return r, err
}

func defaultGroups() []transform {
	var out []transform
	for _, g := range keAlgs {
		out = append(out, transform{ttKE, g.id, 0})
	}
	return out
}

func ts(typ int, algs []alg) []transform {
	var out []transform
	for _, a := range algs {
		out = append(out, transform{typ, a.id, a.keyLen})
	}
	return out
}

// proposalsFor builds AEAD and non-AEAD proposals for the given sets.
func proposalsFor(encs []alg, prfs []alg, integs []alg, groups []transform, extra []transform) []proposal {
	var aead, cbc []alg
	for _, e := range encs {
		if e.aead {
			aead = append(aead, e)
		} else {
			cbc = append(cbc, e)
		}
	}
	var props []proposal
	if len(aead) > 0 {
		p := append(append(append(ts(ttEncr, aead), ts(ttPRF, prfs)...), groups...), extra...)
		props = append(props, p)
	}
	if len(cbc) > 0 && len(integs) > 0 {
		p := append(append(append(append(ts(ttEncr, cbc), ts(ttPRF, prfs)...), ts(ttInteg, integs)...), groups...), extra...)
		props = append(props, p)
	}
	return props
}

// accepted classifies an IKE_SA_INIT answer: SA or INVALID_KE_PAYLOAD
// means the proposal was acceptable.
func accepted(r *response, err error) (bool, int) {
	if err != nil || r == nil {
		return false, 0
	}
	if len(r.chosen) > 0 {
		return true, 0
	}
	if g, ok := r.notifies[ntInvalidKE]; ok && len(g) >= 2 {
		return true, int(binary.BigEndian.Uint16(g))
	}
	return false, 0
}

// Scan probes host:port (500 or 4500).
func Scan(ctx context.Context, host string, port int, o Options) (*model.IKEResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	p := &prober{addr: net.JoinHostPort(host, strconv.Itoa(port)), natt: port == 4500, o: o}
	res := &model.IKEResult{Port: port, NATT: p.natt}

	// 1. Baseline IKEv2: offer everything, learn the preferred group.
	all := proposalsFor(encAlgs, prfAlgs, integAlgs, defaultGroups(), nil)
	r, err := p.initV2(ctx, all, 19, res)
	ok, want := accepted(r, err)
	if ok && want != 0 {
		r, err = p.initV2(ctx, all, want, res)
		ok, _ = accepted(r, err)
	}
	if r != nil {
		res.IKEv2 = r.isV2 && (ok || len(r.notifies) > 0)
		collectInfo(r, res)
	}
	if ok {
		for _, t := range r.chosen {
			if t.typ == ttKE {
				res.PreferredGroup = AlgName(t.id)
			}
		}
		if res.PreferredGroup == "" && want != 0 {
			res.PreferredGroup = AlgName(want)
		}
	}

	// 2. Enumerate transforms (each probe narrows one transform type).
	if res.IKEv2 && ok && !o.Quick {
		groups := defaultGroups()
		probe := func(typ string, a alg, props []proposal) {
			r, err := p.initV2(ctx, props, 19, res)
			acc, _ := accepted(r, err)
			res.Transforms = append(res.Transforms, model.IKETransform{Type: typ, ID: a.id, KeyLen: a.keyLen, Name: a.name,
				Supported: acc, Strength: a.str, Quantum: a.q, Note: a.note})
		}
		for _, e := range encAlgs {
			probe("encryption", e, proposalsFor([]alg{e}, prfAlgs, integAlgs, groups, nil))
		}
		for _, f := range prfAlgs {
			probe("prf", f, proposalsFor(encAlgs, []alg{f}, integAlgs, groups, nil))
		}
		for _, i := range integAlgs {
			probe("integrity", i, proposalsFor(nonAEAD(encAlgs), prfAlgs, []alg{i}, groups, nil))
		}
		for _, g := range keAlgs {
			probe("dh", g, proposalsFor(encAlgs, prfAlgs, integAlgs, []transform{{ttKE, g.id, 0}}, nil))
		}
		// RFC 9370 additional key exchange with ML-KEM: offer it in a
		// first proposal and a fallback without it; supported only if the
		// responder picks the ML-KEM transform.
		for _, k := range addKEAlgs {
			with := proposalsFor(encAlgs, prfAlgs, integAlgs, groups, []transform{{ttADDKE, k.id, 0}})
			props := append(with, all...)
			r, err := p.initV2(ctx, props, 19, res)
			if _, g := accepted(r, err); g != 0 {
				r, err = p.initV2(ctx, props, g, res)
			}
			acc := false
			if err == nil && r != nil {
				for _, t := range r.chosen {
					if t.typ == ttADDKE && t.id == k.id {
						acc = true
					}
				}
			}
			res.Transforms = append(res.Transforms, model.IKETransform{Type: "addke", ID: k.id, Name: k.name + " (additional key exchange)",
				Supported: acc, Strength: k.str, Quantum: k.q, Note: "RFC 9370 hybrid post-quantum key exchange"})
		}
	}

	// 3. IKEv1 Main Mode and Aggressive Mode.
	mm, err1 := p.exchange(ctx, v1Message(2, false))
	if err1 == nil && mm != nil && !mm.isV2 && mm.v1Chosen != nil {
		res.IKEv1MainMode = true
		res.Transforms = append(res.Transforms, v1Transform("IKEv1 Main Mode", mm.v1Chosen))
		collectInfo(mm, res)
	}
	am, err2 := p.exchange(ctx, v1Message(4, true))
	if err2 == nil && am != nil && !am.isV2 && am.v1Chosen != nil {
		res.IKEv1Aggressive = true
		res.IKEv1AggressivePSK = am.hasHash && am.v1Chosen[3] == 1
		res.Transforms = append(res.Transforms, v1Transform("IKEv1 Aggressive Mode", am.v1Chosen))
		collectInfo(am, res)
	}

	if !res.IKEv2 && !res.IKEv1MainMode && !res.IKEv1Aggressive {
		if err != nil {
			return nil, fmt.Errorf("no IKE response on UDP %d (%v)", port, err)
		}
		return nil, fmt.Errorf("no usable IKE response on UDP %d", port)
	}
	sort.SliceStable(res.Transforms, func(i, j int) bool { return typeRank(res.Transforms[i].Type) < typeRank(res.Transforms[j].Type) })
	return res, nil
}

func typeRank(t string) int {
	switch t {
	case "encryption":
		return 0
	case "prf":
		return 1
	case "integrity":
		return 2
	case "dh":
		return 3
	case "addke":
		return 4
	}
	return 5
}

func nonAEAD(a []alg) []alg {
	var out []alg
	for _, x := range a {
		if !x.aead {
			out = append(out, x)
		}
	}
	return out
}

func collectInfo(r *response, res *model.IKEResult) {
	if _, ok := r.notifies[ntFragSupported]; ok {
		res.Fragmentation = true
	}
	if _, ok := r.notifies[ntIntermediate]; ok {
		res.Intermediate = true
	}
	if r.certReqs > res.CertRequests {
		res.CertRequests = r.certReqs
	}
	for _, v := range r.vendorIDs {
		name := vendorName(v)
		dup := false
		for _, x := range res.VendorIDs {
			if x == name {
				dup = true
			}
		}
		if !dup {
			res.VendorIDs = append(res.VendorIDs, name)
		}
	}
}

// ---------------------------------------------------------------------------
// IKEv1

var (
	v1Enc   = []struct{ id, keyLen int }{{7, 256}, {7, 128}, {5, 0}, {1, 0}}
	v1Hash  = []int{4, 2, 1}
	v1Auth  = []int{1, 3}
	v1Group = []int{14, 2, 5}
)

// v1Message builds a Main Mode (2) or Aggressive Mode (4) first message.
func v1Message(exch byte, aggressive bool) []byte {
	var trs bytes.Buffer
	n := 0
	var list [][]byte
	auths := v1Auth
	groups := v1Group
	if aggressive {
		auths = []int{1} // PSK: the interesting case
		groups = []int{2}
	}
	for _, g := range groups {
		for _, e := range v1Enc {
			for _, h := range v1Hash {
				for _, a := range auths {
					var at bytes.Buffer
					tv := func(t, v int) { be16(&at, 0x8000|t); be16(&at, v) }
					tv(1, e.id)
					if e.keyLen > 0 {
						tv(14, e.keyLen)
					}
					tv(2, h)
					tv(3, a)
					tv(4, g)
					tv(11, 1)
					tv(12, 28800)
					list = append(list, at.Bytes())
				}
			}
		}
	}
	for i, a := range list {
		next := byte(3)
		if i == len(list)-1 {
			next = 0
		}
		trs.Write([]byte{next, 0})
		be16(&trs, 8+len(a))
		trs.Write([]byte{byte(i + 1), 1, 0, 0})
		trs.Write(a)
		n++
	}
	var prop bytes.Buffer
	prop.Write([]byte{0, 0})
	be16(&prop, 8+trs.Len())
	prop.Write([]byte{1, 1, 0, byte(n)})
	prop.Write(trs.Bytes())
	sa := append([]byte{0, 0, 0, 1, 0, 0, 0, 1}, prop.Bytes()...)
	pls := []payload{{1, sa}}
	if aggressive {
		nonce := make([]byte, 20)
		rand.Read(nonce)
		id := append([]byte{2, 0, 0, 0}, "qcertchecker.invalid"...) // ID_FQDN
		pls = append(pls, payload{4, keData(2)}, payload{10, nonce}, payload{5, id})
	}
	return encodeMessage(spi(), exch, 0, 0x10, pls)
}

func v1Transform(mode string, attrs map[int]int) model.IKETransform {
	enc := map[int]string{1: "DES", 5: "3DES", 7: "AES"}[attrs[1]]
	if attrs[14] > 0 {
		enc += "-" + strconv.Itoa(attrs[14])
	}
	hash := map[int]string{1: "MD5", 2: "SHA1", 4: "SHA2-256", 5: "SHA2-384", 6: "SHA2-512"}[attrs[2]]
	auth := map[int]string{1: "PSK", 3: "RSA signature", 65001: "XAUTH PSK"}[attrs[3]]
	if auth == "" {
		auth = "auth " + strconv.Itoa(attrs[3])
	}
	str := "weak"
	switch {
	case attrs[1] == 1 || attrs[2] == 1 || attrs[4] == 1 || attrs[4] == 2:
		str = "insecure"
	case attrs[1] == 5 || attrs[2] == 2:
		str = "weak"
	default:
		str = "acceptable"
	}
	return model.IKETransform{Type: "ikev1", ID: attrs[1], KeyLen: attrs[14],
		Name: fmt.Sprintf("%s: %s / %s / %s / %s", mode, enc, hash, auth, AlgName(attrs[4])), Supported: true,
		Strength: str, Quantum: model.QuantumVulnerable, Note: "IKEv1 is deprecated (RFC 9395)"}
}

// Known vendor IDs (MD5 or fixed strings published by implementations).
var vendors = map[string]string{
	"4a131c81070358455c5728f20e95452f":                         "RFC 3947 NAT-T",
	"afcad71368a1f1c96b8696fc77570100":                         "Dead Peer Detection v1.0",
	"09002689dfd6b712":                                         "XAUTH",
	"12f5f28c457168a9702d9fe274cc0100":                         "Cisco Unity",
	"882fe56d6fd20dbc2251613b2ebe5beb":                         "strongSwan",
	"1e2b516905991c7d7c96fcbfb587e461":                         "Microsoft Windows",
	"01528bbbc00696121849ab9a1c5b2a51":                         "Microsoft MS NT5 ISAKMPOAKLEY v9",
	"4048b7d56ebce88525e7de7f00d6c2d3":                         "IKE Fragmentation",
	"166f932d55eb64d8e4df4fd37e2313f0d0fd84510000000000000000": "Juniper / NetScreen",
	"4865617274426561745f4e6f74696679386b0100":                 "Cisco Heartbeat Notify",
	"8299031757a36082c6a621de00000000":                         "FortiGate",
	"6a7434c19d7e36f9b6c8d4120000000000000000":                 "Palo Alto Networks",
}

func vendorName(v []byte) string {
	h := hex.EncodeToString(v)
	if n, ok := vendors[h]; ok {
		return n
	}
	for k, n := range vendors {
		if strings.HasPrefix(h, k) {
			return n
		}
	}
	if s := string(v); len(s) > 3 && isPrintable(s) {
		return s
	}
	return "unknown (" + h + ")"
}

func isPrintable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}
