// Package smbscan inspects an SMB server (TCP 445) without authenticating:
// it probes SMB 1 and each SMB 2/3 dialect, reads the signing and
// encryption capabilities, the SMB 3.1.1 negotiate contexts (encryption
// ciphers, signing algorithms, pre-auth integrity, compression) and the
// SPNEGO authentication hint, and starts an anonymous NTLM exchange to read
// the server's NetBIOS/DNS names and OS version from the NTLM CHALLENGE.
// No session is established and no credentials are sent.
package smbscan

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
	"unicode/utf16"

	"github.com/rom/qcertchecker/internal/model"
)

// Options configure a scan.
type Options struct {
	Timeout time.Duration
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// SMB 2/3 dialect revisions.
var dialects = []struct {
	code uint16
	name string
}{
	{0x0202, "SMB 2.0.2"}, {0x0210, "SMB 2.1"}, {0x0300, "SMB 3.0"}, {0x0302, "SMB 3.0.2"}, {0x0311, "SMB 3.1.1"},
}

// DialectName names a dialect revision.
func DialectName(code uint16) string {
	for _, d := range dialects {
		if d.code == code {
			return d.name
		}
	}
	return fmt.Sprintf("0x%04x", code)
}

var cipherNames = map[uint16]string{1: "AES-128-CCM", 2: "AES-128-GCM", 3: "AES-256-CCM", 4: "AES-256-GCM"}
var signingNames = map[uint16]string{0: "HMAC-SHA256", 1: "AES-CMAC", 2: "AES-GMAC"}
var compressionNames = map[uint16]string{1: "LZNT1", 2: "LZ77", 3: "LZ77+Huffman", 4: "Pattern_V1", 5: "LZ4"}

type conn struct {
	c       net.Conn
	timeout time.Duration
	msgID   uint64
}

func dial(ctx context.Context, addr string, o Options) (*conn, error) {
	dctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	var c net.Conn
	var err error
	if o.Dial != nil {
		c, err = o.Dial(dctx, "tcp", addr)
	} else {
		var d net.Dialer
		c, err = d.DialContext(dctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	return &conn{c: c, timeout: o.Timeout}, nil
}

// roundTrip sends one NetBIOS-framed SMB message and returns the reply.
func (s *conn) roundTrip(msg []byte) ([]byte, error) {
	s.c.SetDeadline(time.Now().Add(s.timeout))
	frame := make([]byte, 4, 4+len(msg))
	binary.BigEndian.PutUint32(frame, uint32(len(msg)))
	if _, err := s.c.Write(append(frame, msg...)); err != nil {
		return nil, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(s.c, hdr); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr) & 0xffffff)
	if n < 4 || n > 1<<20 {
		return nil, fmt.Errorf("unexpected SMB frame length %d", n)
	}
	resp := make([]byte, n)
	_, err := io.ReadFull(s.c, resp)
	return resp, err
}

// ---------------------------------------------------------------------------
// SMB 1

func smb1Negotiate() []byte {
	h := make([]byte, 32)
	copy(h, "\xffSMB")
	h[4] = 0x72 // SMB_COM_NEGOTIATE
	h[9] = 0x18
	binary.LittleEndian.PutUint16(h[10:], 0xc853)
	binary.LittleEndian.PutUint16(h[26:], 0xfeff) // PID
	dialect := append([]byte{0x02}, "NT LM 0.12\x00"...)
	body := []byte{0, byte(len(dialect)), byte(len(dialect) >> 8)}
	return append(append(h, body...), dialect...)
}

// probeSMB1 reports whether the server accepts the NT LM 0.12 dialect.
func probeSMB1(ctx context.Context, addr string, o Options) (bool, error) {
	c, err := dial(ctx, addr, o)
	if err != nil {
		return false, err
	}
	defer c.c.Close()
	resp, err := c.roundTrip(smb1Negotiate())
	if err != nil {
		return false, nil // SMB1 disabled servers usually drop the connection
	}
	if len(resp) < 37 || !bytes.Equal(resp[:4], []byte("\xffSMB")) {
		return false, nil
	}
	status := binary.LittleEndian.Uint32(resp[5:])
	idx := binary.LittleEndian.Uint16(resp[33:])
	return status == 0 && idx != 0xffff, nil
}

// ---------------------------------------------------------------------------
// SMB 2/3

func smb2Header(cmd uint16, msgID uint64) []byte {
	h := make([]byte, 64)
	copy(h, "\xfeSMB")
	binary.LittleEndian.PutUint16(h[4:], 64)
	binary.LittleEndian.PutUint16(h[12:], cmd)
	binary.LittleEndian.PutUint16(h[14:], 31) // credits requested
	binary.LittleEndian.PutUint64(h[24:], msgID)
	binary.LittleEndian.PutUint32(h[32:], 0xfeff)
	return h
}

func pad8(b []byte) []byte {
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	return b
}

func negContext(typ uint16, data []byte) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint16(b, typ)
	binary.LittleEndian.PutUint16(b[2:], uint16(len(data)))
	return append(b, data...)
}

func u16s(v ...uint16) []byte {
	b := make([]byte, 2*len(v))
	for i, x := range v {
		binary.LittleEndian.PutUint16(b[2*i:], x)
	}
	return b
}

// negotiateReq builds an SMB2 NEGOTIATE offering dls; for 3.1.1 it adds
// contexts offering ciphers, signing and compression algorithms.
func negotiateReq(dls []uint16, ciphers []uint16) []byte {
	body := make([]byte, 36)
	binary.LittleEndian.PutUint16(body, 36)
	binary.LittleEndian.PutUint16(body[2:], uint16(len(dls)))
	binary.LittleEndian.PutUint16(body[4:], 1)          // signing enabled
	binary.LittleEndian.PutUint32(body[8:], 0x0000007f) // all capabilities incl. encryption
	rand.Read(body[12:28])
	body = append(body, u16s(dls...)...)
	has311 := false
	for _, d := range dls {
		if d == 0x0311 {
			has311 = true
		}
	}
	msg := append(smb2Header(0, 0), body...)
	if has311 {
		msg = pad8(msg)
		ctxOff := len(msg)
		salt := make([]byte, 32)
		rand.Read(salt)
		var ctxs [][]byte
		ctxs = append(ctxs, negContext(1, append(append(u16s(1, 32), u16s(1)...), salt...))) // SHA-512
		ctxs = append(ctxs, negContext(2, append(u16s(uint16(len(ciphers))), u16s(ciphers...)...)))
		ctxs = append(ctxs, negContext(8, append(u16s(3), u16s(2, 1, 0)...)))                              // signing
		ctxs = append(ctxs, negContext(3, append(append(u16s(5, 0), 0, 0, 0, 0), u16s(5, 4, 3, 2, 1)...))) // compression
		for i, c := range ctxs {
			msg = append(msg, c...)
			if i < len(ctxs)-1 {
				msg = pad8(msg)
			}
		}
		binary.LittleEndian.PutUint32(msg[64+28:], uint32(ctxOff))
		binary.LittleEndian.PutUint16(msg[64+32:], uint16(len(ctxs)))
	}
	return msg
}

type negResp struct {
	status       uint32
	dialect      uint16
	securityMode uint16
	capabilities uint32
	guid         []byte
	secBuf       []byte
	cipher       uint16
	signing      uint16
	hasSigning   bool
	preauth      uint16
	compression  []uint16
}

func parseNegResp(b []byte) (*negResp, error) {
	if len(b) < 64+64 || !bytes.Equal(b[:4], []byte("\xfeSMB")) {
		if len(b) >= 4 && bytes.Equal(b[:4], []byte("\xffSMB")) {
			return nil, errors.New("server answered with SMB 1 only")
		}
		return nil, errors.New("not an SMB2 response")
	}
	r := &negResp{status: binary.LittleEndian.Uint32(b[8:])}
	p := b[64:]
	r.securityMode = binary.LittleEndian.Uint16(p[2:])
	r.dialect = binary.LittleEndian.Uint16(p[4:])
	ctxCount := int(binary.LittleEndian.Uint16(p[6:]))
	r.guid = p[8:24]
	r.capabilities = binary.LittleEndian.Uint32(p[24:])
	secOff := int(binary.LittleEndian.Uint16(p[56:]))
	secLen := int(binary.LittleEndian.Uint16(p[58:]))
	if secOff+secLen <= len(b) && secOff >= 64 {
		r.secBuf = b[secOff : secOff+secLen]
	}
	if r.dialect == 0x0311 && ctxCount > 0 {
		off := int(binary.LittleEndian.Uint32(p[60:]))
		for i := 0; i < ctxCount && off+8 <= len(b); i++ {
			typ := binary.LittleEndian.Uint16(b[off:])
			l := int(binary.LittleEndian.Uint16(b[off+2:]))
			if off+8+l > len(b) {
				break
			}
			d := b[off+8 : off+8+l]
			switch typ {
			case 1:
				if len(d) >= 6 {
					r.preauth = binary.LittleEndian.Uint16(d[4:])
				}
			case 2:
				if len(d) >= 4 {
					r.cipher = binary.LittleEndian.Uint16(d[2:])
				}
			case 3:
				if len(d) >= 8 {
					n := int(binary.LittleEndian.Uint16(d))
					for j := 0; j < n && 8+2*j+2 <= len(d); j++ {
						r.compression = append(r.compression, binary.LittleEndian.Uint16(d[8+2*j:]))
					}
				}
			case 8:
				if len(d) >= 4 {
					r.signing, r.hasSigning = binary.LittleEndian.Uint16(d[2:]), true
				}
			}
			off += 8 + l
			for off%8 != 0 {
				off++
			}
		}
	}
	return r, nil
}

func (s *conn) negotiate(dls []uint16, ciphers []uint16) (*negResp, error) {
	resp, err := s.roundTrip(negotiateReq(dls, ciphers))
	if err != nil {
		return nil, err
	}
	return parseNegResp(resp)
}

var allCiphers = []uint16{4, 3, 2, 1}

// Known SPNEGO mechanism OIDs (DER, without tag/length).
var mechOIDs = []struct {
	der  string
	name string
}{
	{"2b0601040182370202 0a", "NTLMSSP"},
	{"2a864882f712010202", "Kerberos (MS)"},
	{"2a864886f712010202", "Kerberos"},
	{"2a864886f71201020203", "Kerberos user-to-user"},
	{"2b06010401823702021e", "NEGOEX"},
}

func authMechanisms(buf []byte) []string {
	var out []string
	for _, m := range mechOIDs {
		raw, _ := hex.DecodeString(stripSpaces(m.der))
		needle := append([]byte{0x06, byte(len(raw))}, raw...)
		if bytes.Contains(buf, needle) {
			out = append(out, m.name)
		}
	}
	return out
}

func stripSpaces(s string) string { return string(bytes.ReplaceAll([]byte(s), []byte(" "), nil)) }

// ---------------------------------------------------------------------------
// NTLM

// spnegoNTLMNegotiate wraps an NTLMSSP NEGOTIATE in a SPNEGO NegTokenInit.
func spnegoNTLMNegotiate() []byte {
	ntlm := []byte("NTLMSSP\x00")
	ntlm = binary.LittleEndian.AppendUint32(ntlm, 1)
	ntlm = binary.LittleEndian.AppendUint32(ntlm, 0xe2088297)
	ntlm = append(ntlm, make([]byte, 16)...)            // domain + workstation fields
	ntlm = append(ntlm, 10, 0, 0x61, 0x4a, 0, 0, 0, 15) // version 10.0.19041, NTLM rev 15
	der := func(tag byte, body []byte) []byte {
		l := len(body)
		var lb []byte
		switch {
		case l < 0x80:
			lb = []byte{byte(l)}
		case l < 0x100:
			lb = []byte{0x81, byte(l)}
		default:
			lb = []byte{0x82, byte(l >> 8), byte(l)}
		}
		return append(append([]byte{tag}, lb...), body...)
	}
	ntlmOID, _ := hex.DecodeString("2b06010401823702020a")
	mechTypes := der(0xa0, der(0x30, der(0x06, ntlmOID)))
	mechToken := der(0xa2, der(0x04, ntlm))
	negTokenInit := der(0xa0, der(0x30, append(mechTypes, mechToken...)))
	spnegoOID, _ := hex.DecodeString("2b0601050502")
	return der(0x60, append(der(0x06, spnegoOID), negTokenInit...))
}

func sessionSetup(msgID uint64, blob []byte) []byte {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body, 25)
	body[3] = 1 // signing enabled
	binary.LittleEndian.PutUint32(body[4:], 1)
	binary.LittleEndian.PutUint16(body[12:], 64+24)
	binary.LittleEndian.PutUint16(body[14:], uint16(len(blob)))
	return append(append(smb2Header(1, msgID), body...), blob...)
}

func utf16le(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// parseChallenge fills NTLM CHALLENGE details into res.
func parseChallenge(buf []byte, res *model.SMBResult) bool {
	i := bytes.Index(buf, []byte("NTLMSSP\x00\x02\x00\x00\x00"))
	if i < 0 {
		return false
	}
	m := buf[i:]
	if len(m) < 56 {
		return false
	}
	flags := binary.LittleEndian.Uint32(m[20:])
	tiLen := int(binary.LittleEndian.Uint16(m[40:]))
	tiOff := int(binary.LittleEndian.Uint32(m[44:]))
	if flags&0x02000000 != 0 && len(m) >= 56 {
		major, minor := m[48], m[49]
		build := binary.LittleEndian.Uint16(m[50:])
		res.OSVersion = WindowsVersion(major, minor, build)
	}
	if tiOff+tiLen <= len(m) {
		ti := m[tiOff : tiOff+tiLen]
		for len(ti) >= 4 {
			id := binary.LittleEndian.Uint16(ti)
			l := int(binary.LittleEndian.Uint16(ti[2:]))
			if id == 0 || 4+l > len(ti) {
				break
			}
			v := utf16le(ti[4 : 4+l])
			switch id {
			case 1:
				res.NetBIOSComputer = v
			case 2:
				res.NetBIOSDomain = v
			case 3:
				res.DNSComputer = v
			case 4:
				res.DNSDomain = v
			}
			ti = ti[4+l:]
		}
	}
	return true
}

// WindowsVersion renders the NTLM VERSION field.
func WindowsVersion(major, minor byte, build uint16) string {
	v := fmt.Sprintf("%d.%d build %d", major, minor, build)
	names := map[string]string{"5.0": "Windows 2000", "5.1": "Windows XP", "5.2": "Windows Server 2003 / XP x64",
		"6.0": "Windows Vista / Server 2008", "6.1": "Windows 7 / Server 2008 R2", "6.2": "Windows 8 / Server 2012", "6.3": "Windows 8.1 / Server 2012 R2"}
	if n, ok := names[fmt.Sprintf("%d.%d", major, minor)]; ok {
		return v + " (" + n + ")"
	}
	if major == 10 {
		switch {
		case build == 14393:
			return v + " (Windows Server 2016 / Windows 10 1607)"
		case build == 17763:
			return v + " (Windows Server 2019 / Windows 10 1809)"
		case build == 20348:
			return v + " (Windows Server 2022)"
		case build == 26100:
			return v + " (Windows Server 2025 / Windows 11 24H2)"
		case build >= 22000:
			return v + " (Windows 11)"
		default:
			return v + " (Windows 10 / Server)"
		}
	}
	return v
}

// ---------------------------------------------------------------------------

// Scan inspects the SMB server at host:port.
func Scan(ctx context.Context, host string, port int, o Options) (*model.SMBResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	res := &model.SMBResult{}

	// Full negotiate: best dialect, flags, contexts, SPNEGO hint, NTLM.
	c, err := dial(ctx, addr, o)
	if err != nil {
		return nil, err
	}
	all := []uint16{0x0202, 0x0210, 0x0300, 0x0302, 0x0311}
	nr, err := c.negotiate(all, allCiphers)
	if err != nil {
		c.c.Close()
		smb1, _ := probeSMB1(ctx, addr, o)
		if smb1 {
			res.SMB1 = true
			res.Dialects = append(res.Dialects, model.SMBDialect{Name: "SMB 1 (NT LM 0.12)", Supported: true})
			res.MaxDialect = "SMB 1"
			res.Error = "SMB 2/3 not supported: " + err.Error()
			return res, nil
		}
		return nil, fmt.Errorf("SMB negotiate: %w", err)
	}
	if nr.status != 0 {
		c.c.Close()
		return nil, fmt.Errorf("SMB negotiate refused (status 0x%08x)", nr.status)
	}
	res.MaxDialect = DialectName(nr.dialect)
	res.SigningEnabled = nr.securityMode&1 != 0
	res.SigningRequired = nr.securityMode&2 != 0
	res.EncryptionCap = nr.capabilities&0x40 != 0 || nr.cipher != 0
	res.ServerGUID = guidString(nr.guid)
	res.AuthMechanisms = authMechanisms(nr.secBuf)
	if nr.preauth == 1 {
		res.PreauthIntegrity = "SHA-512"
	}
	if nr.hasSigning {
		res.SigningAlgorithms = append(res.SigningAlgorithms, signingNames[nr.signing])
	}
	for _, a := range nr.compression {
		if n, ok := compressionNames[a]; ok {
			res.Compression = append(res.Compression, n)
		}
	}
	// Anonymous NTLM challenge on the same connection.
	if resp, err := c.roundTrip(sessionSetup(1, spnegoNTLMNegotiate())); err == nil {
		parseChallenge(resp, res)
	}
	c.c.Close()

	// SMB 1.
	res.SMB1, _ = probeSMB1(ctx, addr, o)
	res.Dialects = append(res.Dialects, model.SMBDialect{Name: "SMB 1 (NT LM 0.12)", Supported: res.SMB1})

	// Each SMB 2/3 dialect on its own.
	for _, d := range dialects {
		ok := false
		if c, err := dial(ctx, addr, o); err == nil {
			if r, err := c.negotiate([]uint16{d.code}, allCiphers); err == nil && r.status == 0 && r.dialect == d.code {
				ok = true
			}
			c.c.Close()
		}
		res.Dialects = append(res.Dialects, model.SMBDialect{Name: d.name, Code: d.code, Supported: ok})
	}

	// SMB 3.1.1 encryption ciphers, one at a time.
	if nr.dialect == 0x0311 {
		for _, ci := range allCiphers {
			if c, err := dial(ctx, addr, o); err == nil {
				if r, err := c.negotiate([]uint16{0x0311}, []uint16{ci}); err == nil && r.status == 0 && r.cipher == ci {
					res.Ciphers = append(res.Ciphers, cipherNames[ci])
				}
				c.c.Close()
			}
		}
	}
	return res, nil
}

func guidString(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint16(b[4:]),
		binary.LittleEndian.Uint16(b[6:]), b[8:10], b[10:16])
}
