package tlsscan

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/rom/qcertchecker/internal/tlsreg"
)

// TLS extension code points used by the prober.
const (
	extServerName        uint16 = 0
	extStatusRequest     uint16 = 5
	extSupportedGroups   uint16 = 10
	extECPointFormats    uint16 = 11
	extSignatureAlgs     uint16 = 13
	extHeartbeat         uint16 = 15
	extALPN              uint16 = 16
	extSCT               uint16 = 18
	extEncryptThenMAC    uint16 = 22
	extExtendedMasterSec uint16 = 23
	extSessionTicket     uint16 = 35
	extSupportedVersions uint16 = 43
	extPSKModes          uint16 = 45
	extKeyShare          uint16 = 51
	extRenegotiationInfo uint16 = 0xff01
)

const (
	recordChangeCipher uint8 = 20
	recordAlert        uint8 = 21
	recordHandshake    uint8 = 22
	recordAppData      uint8 = 23

	hsServerHello       uint8 = 2
	hsCertificate       uint8 = 11
	hsServerKeyExchange uint8 = 12
	hsCertificateReq    uint8 = 13
	hsServerHelloDone   uint8 = 14
	hsCertificateStatus uint8 = 22
)

// Alert descriptions of interest.
const (
	alertHandshakeFailure    = 40
	alertProtocolVersion     = 70
	alertInappropriateFallbk = 86
)

// helloRetryRandom marks a HelloRetryRequest (RFC 8446 §4.1.3).
var helloRetryRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// helloConfig describes one ClientHello.
type helloConfig struct {
	version        uint16 // legacy client_version
	tls13          bool   // send supported_versions = {1.3}
	ciphers        []uint16
	groups         []uint16
	keyShareX25519 bool
	sigAlgs        []uint16
	sni            string
	alpn           []string
	compression    bool
	renegSCSV      bool
	fallbackSCSV   bool
	noExtensions   bool
	statusRequest  bool
	// versions overrides supported_versions (TLS 1.3 clients that also
	// offer 1.2); implies tls13.
	versions []uint16
	// grease adds RFC 8701 GREASE values to ciphers, groups, versions and
	// an empty GREASE extension.
	grease bool
	// noHeartbeat omits the heartbeat extension.
	noHeartbeat bool
}

// serverResponse is what the prober learned from the server's first flight.
type serverResponse struct {
	alert       bool
	alertDesc   uint8
	version     uint16 // negotiated version
	legacyVer   uint16
	cipher      uint16
	compression uint8
	hrr         bool
	group       uint16 // key_share group (1.3) or ECDHE curve (≤1.2)
	hasGroup    bool
	dhBits      int    // DHE prime size (≤1.2)
	skeSigAlg   uint16 // ServerKeyExchange signature scheme (1.2)
	hasSkeSig   bool
	extensions  map[uint16][]byte
	certs       [][]byte
	gotDone     bool
}

func (r *serverResponse) hasExt(id uint16) bool {
	_, ok := r.extensions[id]
	return ok
}

// alpnSelected returns the ALPN protocol selected in the ServerHello.
func (r *serverResponse) alpnSelected() string {
	b, ok := r.extensions[extALPN]
	if !ok || len(b) < 3 {
		return ""
	}
	l := int(b[2])
	if 3+l > len(b) {
		return ""
	}
	return string(b[3 : 3+l])
}

func u16(b *bytes.Buffer, v uint16) { b.WriteByte(byte(v >> 8)); b.WriteByte(byte(v)) }

func u24(b *bytes.Buffer, v int) {
	b.WriteByte(byte(v >> 16))
	b.WriteByte(byte(v >> 8))
	b.WriteByte(byte(v))
}

func ext(b *bytes.Buffer, id uint16, body []byte) {
	u16(b, id)
	u16(b, uint16(len(body)))
	b.Write(body)
}

// buildClientHello serialises a ClientHello record.
func buildClientHello(cfg helloConfig) ([]byte, error) {
	var hs bytes.Buffer
	u16(&hs, cfg.version)
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	hs.Write(random)
	if cfg.version >= tlsreg.VersionTLS10 {
		sid := make([]byte, 32)
		rand.Read(sid)
		hs.WriteByte(32)
		hs.Write(sid)
	} else {
		hs.WriteByte(0)
	}
	ciphers := append([]uint16(nil), cfg.ciphers...)
	if cfg.grease {
		ciphers = append([]uint16{0x0a0a}, ciphers...)
	}
	if cfg.renegSCSV {
		ciphers = append(ciphers, 0x00FF)
	}
	if cfg.fallbackSCSV {
		ciphers = append(ciphers, 0x5600)
	}
	u16(&hs, uint16(2*len(ciphers)))
	for _, c := range ciphers {
		u16(&hs, c)
	}
	if cfg.compression {
		hs.Write([]byte{2, 1, 0})
	} else {
		hs.Write([]byte{1, 0})
	}

	if !cfg.noExtensions {
		var exts bytes.Buffer
		if cfg.sni != "" && net.ParseIP(cfg.sni) == nil {
			var sn bytes.Buffer
			u16(&sn, uint16(len(cfg.sni)+3))
			sn.WriteByte(0)
			u16(&sn, uint16(len(cfg.sni)))
			sn.WriteString(cfg.sni)
			ext(&exts, extServerName, sn.Bytes())
		}
		if !cfg.renegSCSV && cfg.version >= tlsreg.VersionTLS10 {
			ext(&exts, extRenegotiationInfo, []byte{0})
		}
		if cfg.grease {
			ext(&exts, 0x2a2a, nil)
		}
		if len(cfg.groups) > 0 {
			groups := cfg.groups
			if cfg.grease {
				groups = append([]uint16{0x1a1a}, groups...)
			}
			var g bytes.Buffer
			u16(&g, uint16(2*len(groups)))
			for _, id := range groups {
				u16(&g, id)
			}
			ext(&exts, extSupportedGroups, g.Bytes())
			ext(&exts, extECPointFormats, []byte{1, 0})
		}
		if len(cfg.sigAlgs) > 0 && (cfg.version >= tlsreg.VersionTLS12 || cfg.tls13 || len(cfg.versions) > 0) {
			var s bytes.Buffer
			u16(&s, uint16(2*len(cfg.sigAlgs)))
			for _, id := range cfg.sigAlgs {
				u16(&s, id)
			}
			ext(&exts, extSignatureAlgs, s.Bytes())
		}
		if len(cfg.alpn) > 0 {
			var a, list bytes.Buffer
			for _, p := range cfg.alpn {
				list.WriteByte(byte(len(p)))
				list.WriteString(p)
			}
			u16(&a, uint16(list.Len()))
			a.Write(list.Bytes())
			ext(&exts, extALPN, a.Bytes())
		}
		if cfg.statusRequest {
			ext(&exts, extStatusRequest, []byte{1, 0, 0, 0, 0})
		}
		ext(&exts, extSessionTicket, nil)
		ext(&exts, extExtendedMasterSec, nil)
		ext(&exts, extEncryptThenMAC, nil)
		if !cfg.noHeartbeat {
			ext(&exts, extHeartbeat, []byte{1}) // peer_allowed_to_send
		}
		ext(&exts, extSCT, nil)
		if cfg.tls13 || len(cfg.versions) > 0 {
			vers := cfg.versions
			if len(vers) == 0 {
				vers = []uint16{tlsreg.VersionTLS13}
			}
			if cfg.grease {
				vers = append([]uint16{0x3a3a}, vers...)
			}
			sv := []byte{byte(2 * len(vers))}
			for _, v := range vers {
				sv = append(sv, byte(v>>8), byte(v))
			}
			ext(&exts, extSupportedVersions, sv)
			ext(&exts, extPSKModes, []byte{1, 1})
			var ks bytes.Buffer
			if cfg.keyShareX25519 {
				priv, err := ecdh.X25519().GenerateKey(rand.Reader)
				if err != nil {
					return nil, err
				}
				pub := priv.PublicKey().Bytes()
				u16(&ks, uint16(4+len(pub)))
				u16(&ks, 29)
				u16(&ks, uint16(len(pub)))
				ks.Write(pub)
			} else {
				u16(&ks, 0)
			}
			ext(&exts, extKeyShare, ks.Bytes())
		}
		// Pad hellos into the 256..511 byte window that trips old F5 bugs
		// (RFC 7685), like browsers do.
		cur := hs.Len() + 2 + exts.Len() + 4
		if cur > 0xff && cur < 0x200 {
			pad := 0x200 - cur
			if pad >= 4 {
				pad -= 4
			} else {
				pad = 1
			}
			ext(&exts, 21, make([]byte, pad))
		}
		u16(&hs, uint16(exts.Len()))
		hs.Write(exts.Bytes())
	}

	var msg bytes.Buffer
	msg.WriteByte(1) // client_hello
	u24(&msg, hs.Len())
	msg.Write(hs.Bytes())

	var rec bytes.Buffer
	rec.WriteByte(recordHandshake)
	recVer := tlsreg.VersionTLS10
	if cfg.version == tlsreg.VersionSSL3 {
		recVer = tlsreg.VersionSSL3
	}
	u16(&rec, recVer)
	u16(&rec, uint16(msg.Len()))
	rec.Write(msg.Bytes())
	return rec.Bytes(), nil
}

var errNotTLS = errors.New("response is not TLS")

// readServerFlight reads records until ServerHelloDone (≤1.2), the end of
// the plaintext part of a TLS 1.3 flight, an alert, or the deadline.
func readServerFlight(c net.Conn, deadline time.Time) (*serverResponse, error) {
	c.SetReadDeadline(deadline)
	resp := &serverResponse{extensions: map[uint16][]byte{}}
	var hsBuf []byte
	gotHello := false
	hdr := make([]byte, 5)
	for {
		if _, err := io.ReadFull(c, hdr); err != nil {
			if gotHello {
				return resp, nil
			}
			return nil, err
		}
		typ := hdr[0]
		if typ < 20 || typ > 24 || hdr[1] > 3 {
			if gotHello {
				return resp, nil
			}
			return nil, errNotTLS
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n > 1<<14+2048 {
			return nil, errNotTLS
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(c, body); err != nil {
			if gotHello {
				return resp, nil
			}
			return nil, err
		}
		switch typ {
		case recordAlert:
			if gotHello {
				return resp, nil
			}
			resp.alert = true
			if len(body) >= 2 {
				resp.alertDesc = body[1]
			}
			return resp, nil
		case recordChangeCipher, recordAppData:
			if gotHello {
				return resp, nil
			}
			return nil, errNotTLS
		case recordHandshake:
			hsBuf = append(hsBuf, body...)
			for len(hsBuf) >= 4 {
				ml := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
				if len(hsBuf) < 4+ml {
					break
				}
				mt, mb := hsBuf[0], hsBuf[4:4+ml]
				hsBuf = hsBuf[4+ml:]
				switch mt {
				case hsServerHello:
					if err := parseServerHello(mb, resp); err != nil {
						return nil, err
					}
					gotHello = true
					if resp.version == tlsreg.VersionTLS13 || resp.hrr {
						return resp, nil
					}
				case hsCertificate:
					resp.certs = parseCertificateMsg(mb)
				case hsServerKeyExchange:
					parseSKE(mb, resp)
				case hsServerHelloDone:
					resp.gotDone = true
					return resp, nil
				}
			}
		}
	}
}

func parseServerHello(b []byte, r *serverResponse) error {
	if len(b) < 38 {
		return errors.New("short ServerHello")
	}
	r.legacyVer = binary.BigEndian.Uint16(b)
	r.version = r.legacyVer
	r.hrr = bytes.Equal(b[2:34], helloRetryRandom)
	p := 34
	sidLen := int(b[p])
	p += 1 + sidLen
	if p+3 > len(b) {
		return errors.New("short ServerHello")
	}
	r.cipher = binary.BigEndian.Uint16(b[p:])
	r.compression = b[p+2]
	p += 3
	if p+2 > len(b) {
		return nil
	}
	el := int(binary.BigEndian.Uint16(b[p:]))
	p += 2
	if p+el > len(b) {
		el = len(b) - p
	}
	exts := b[p : p+el]
	for len(exts) >= 4 {
		id := binary.BigEndian.Uint16(exts)
		l := int(binary.BigEndian.Uint16(exts[2:]))
		if 4+l > len(exts) {
			break
		}
		data := exts[4 : 4+l]
		r.extensions[id] = data
		switch id {
		case extSupportedVersions:
			if len(data) >= 2 {
				r.version = binary.BigEndian.Uint16(data)
			}
		case extKeyShare:
			if len(data) >= 2 {
				r.group = binary.BigEndian.Uint16(data)
				r.hasGroup = true
			}
		}
		exts = exts[4+l:]
	}
	return nil
}

func parseCertificateMsg(b []byte) [][]byte {
	if len(b) < 3 {
		return nil
	}
	total := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
	b = b[3:]
	if total < len(b) {
		b = b[:total]
	}
	var out [][]byte
	for len(b) >= 3 {
		l := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
		if 3+l > len(b) {
			break
		}
		out = append(out, append([]byte(nil), b[3:3+l]...))
		b = b[3+l:]
	}
	return out
}

// parseSKE extracts the ECDHE curve or DHE prime size and the signature
// scheme from a ServerKeyExchange. The message layout depends on the cipher
// suite, so both shapes are attempted.
func parseSKE(b []byte, r *serverResponse) {
	name := tlsreg.SuiteName(r.cipher)
	switch {
	case bytes.Contains([]byte(name), []byte("_ECDHE_")) || bytes.Contains([]byte(name), []byte("_ECDH_anon_")):
		if len(b) >= 4 && b[0] == 3 { // named_curve
			r.group = binary.BigEndian.Uint16(b[1:])
			r.hasGroup = true
			pl := int(b[3])
			rest := b[4:]
			if pl <= len(rest) {
				rest = rest[pl:]
				if r.version >= tlsreg.VersionTLS12 && len(rest) >= 2 {
					r.skeSigAlg = binary.BigEndian.Uint16(rest)
					r.hasSkeSig = true
				}
			}
		}
	case bytes.Contains([]byte(name), []byte("DHE")) || bytes.Contains([]byte(name), []byte("DH_anon")):
		if len(b) >= 2 {
			pl := int(binary.BigEndian.Uint16(b))
			if pl <= len(b)-2 {
				p := b[2 : 2+pl]
				for len(p) > 0 && p[0] == 0 {
					p = p[1:]
				}
				bits := len(p) * 8
				if len(p) > 0 {
					for m := p[0]; m&0x80 == 0 && bits > 0; m <<= 1 {
						bits--
					}
				}
				r.dhBits = bits
				rest := b[2+pl:]
				// g, Ys
				for i := 0; i < 2 && len(rest) >= 2; i++ {
					l := int(binary.BigEndian.Uint16(rest))
					if 2+l > len(rest) {
						rest = nil
						break
					}
					rest = rest[2+l:]
				}
				if r.version >= tlsreg.VersionTLS12 && len(rest) >= 2 {
					r.skeSigAlg = binary.BigEndian.Uint16(rest)
					r.hasSkeSig = true
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// SSLv2

func buildSSLv2Hello() []byte {
	specs := tlsreg.SSLv2CipherSpecs()
	challenge := make([]byte, 16)
	rand.Read(challenge)
	var body bytes.Buffer
	body.WriteByte(1)  // CLIENT-HELLO
	u16(&body, 0x0002) // version
	u16(&body, uint16(3*len(specs)))
	u16(&body, 0) // session id length
	u16(&body, uint16(len(challenge)))
	for _, s := range specs {
		body.WriteByte(byte(s >> 16))
		body.WriteByte(byte(s >> 8))
		body.WriteByte(byte(s))
	}
	body.Write(challenge)
	l := body.Len()
	out := []byte{0x80 | byte(l>>8), byte(l)}
	return append(out, body.Bytes()...)
}

// readSSLv2ServerHello parses a SERVER-HELLO, returning the cipher specs
// and the certificate.
func readSSLv2ServerHello(c net.Conn, deadline time.Time) ([]uint32, []byte, error) {
	c.SetReadDeadline(deadline)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, nil, err
	}
	if hdr[0]&0x80 == 0 {
		return nil, nil, errNotTLS
	}
	l := int(hdr[0]&0x7f)<<8 | int(hdr[1])
	body := make([]byte, l)
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, nil, err
	}
	if len(body) < 11 || body[0] != 4 {
		return nil, nil, fmt.Errorf("not an SSLv2 SERVER-HELLO")
	}
	certLen := int(binary.BigEndian.Uint16(body[5:]))
	specLen := int(binary.BigEndian.Uint16(body[7:]))
	p := 11
	if p+certLen+specLen > len(body) {
		return nil, nil, fmt.Errorf("truncated SSLv2 SERVER-HELLO")
	}
	cert := body[p : p+certLen]
	p += certLen
	var specs []uint32
	for i := 0; i+3 <= specLen; i += 3 {
		s := body[p+i:]
		specs = append(specs, uint32(s[0])<<16|uint32(s[1])<<8|uint32(s[2]))
	}
	return specs, cert, nil
}
