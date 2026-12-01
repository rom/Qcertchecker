// Package ntsscan checks a Network Time Security key-establishment server
// (NTS-KE, RFC 8915; TCP 4460). After a TLS 1.3 handshake with ALPN
// "ntske/1" it sends a key-establishment request and reports what the
// server negotiates: next protocol (NTPv4), AEAD algorithm, the cookies it
// issues and any NTP server/port redirection. The TLS layer itself is
// analysed by the regular TLS scanner.
package ntsscan

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// ALPN is the NTS-KE application protocol.
const ALPN = "ntske/1"

// Record types (RFC 8915 §4).
const (
	recEnd        = 0
	recNextProto  = 1
	recError      = 2
	recWarning    = 3
	recAEAD       = 4
	recCookie     = 5
	recServer     = 6
	recPort       = 7
	criticalBit   = 0x8000
	protoNTPv4    = 0
	maxResponse   = 64 << 10
	maxRecordBody = 16 << 10
)

// AEADName names an AEAD algorithm identifier (IANA "AEAD Algorithms").
func AEADName(id uint16) string {
	switch id {
	case 1:
		return "AEAD_AES_128_GCM"
	case 2:
		return "AEAD_AES_256_GCM"
	case 15:
		return "AEAD_AES_SIV_CMAC_256"
	case 16:
		return "AEAD_AES_SIV_CMAC_384"
	case 17:
		return "AEAD_AES_SIV_CMAC_512"
	case 30:
		return "AEAD_AES_128_GCM_SIV"
	case 31:
		return "AEAD_AES_256_GCM_SIV"
	}
	return "AEAD " + strconv.Itoa(int(id))
}

// ProbeAEADs are offered one at a time to enumerate what the server accepts.
var ProbeAEADs = []uint16{15, 16, 17, 30, 31}

// Options configure a scan.
type Options struct {
	Timeout time.Duration
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	SNI     string
}

func record(typ uint16, critical bool, body []byte) []byte {
	if critical {
		typ |= criticalBit
	}
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
	return append(b, body...)
}

func u16s(v ...uint16) []byte {
	var b []byte
	for _, x := range v {
		b = binary.BigEndian.AppendUint16(b, x)
	}
	return b
}

// Request builds an NTS-KE request offering NTPv4 and the given AEADs.
func Request(aeads ...uint16) []byte {
	var b []byte
	b = append(b, record(recNextProto, true, u16s(protoNTPv4))...)
	b = append(b, record(recAEAD, false, u16s(aeads...))...)
	return append(b, record(recEnd, true, nil)...)
}

// response is a parsed NTS-KE response.
type response struct {
	nextProtos []uint16
	aead       []uint16
	cookies    [][]byte
	server     string
	port       int
	errCode    *uint16
	warnCode   *uint16
	unknown    []uint16
}

func readResponse(r io.Reader) (*response, error) {
	resp := &response{}
	total := 0
	for {
		var h [4]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return nil, fmt.Errorf("reading NTS-KE response: %w", err)
		}
		typ := binary.BigEndian.Uint16(h[:]) &^ criticalBit
		n := int(binary.BigEndian.Uint16(h[2:]))
		total += 4 + n
		if n > maxRecordBody || total > maxResponse {
			return nil, errors.New("NTS-KE response too large")
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, fmt.Errorf("reading NTS-KE record: %w", err)
		}
		list := func() []uint16 {
			var v []uint16
			for i := 0; i+1 < len(body); i += 2 {
				v = append(v, binary.BigEndian.Uint16(body[i:]))
			}
			return v
		}
		switch typ {
		case recEnd:
			return resp, nil
		case recNextProto:
			resp.nextProtos = list()
		case recAEAD:
			resp.aead = list()
		case recCookie:
			resp.cookies = append(resp.cookies, body)
		case recServer:
			resp.server = string(body)
		case recPort:
			if len(body) == 2 {
				resp.port = int(binary.BigEndian.Uint16(body))
			}
		case recError:
			if len(body) == 2 {
				c := binary.BigEndian.Uint16(body)
				resp.errCode = &c
			}
		case recWarning:
			if len(body) == 2 {
				c := binary.BigEndian.Uint16(body)
				resp.warnCode = &c
			}
		default:
			resp.unknown = append(resp.unknown, typ)
		}
	}
}

func errorName(c uint16) string {
	switch c {
	case 0:
		return "Unrecognized Critical Record"
	case 1:
		return "Bad Request"
	case 2:
		return "Internal Server Error"
	}
	return "error " + strconv.Itoa(int(c))
}

// exchange performs one TLS handshake and NTS-KE request.
func exchange(ctx context.Context, addr string, o Options, aeads []uint16) (*response, tls.ConnectionState, error) {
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
		return nil, tls.ConnectionState{}, err
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{ServerName: o.SNI, InsecureSkipVerify: true, // the chain is verified by the TLS scan
		NextProtos: []string{ALPN}, MinVersion: tls.VersionTLS13})
	tc.SetDeadline(time.Now().Add(o.Timeout))
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, tls.ConnectionState{}, fmt.Errorf("TLS 1.3 handshake with ALPN %s: %w", ALPN, err)
	}
	st := tc.ConnectionState()
	if st.NegotiatedProtocol != ALPN {
		return nil, st, fmt.Errorf("server did not negotiate ALPN %s", ALPN)
	}
	if _, err := tc.Write(Request(aeads...)); err != nil {
		return nil, st, err
	}
	resp, err := readResponse(tc)
	return resp, st, err
}

// Scan runs the NTS-KE checks against host:port.
func Scan(ctx context.Context, host string, port int, o Options) (*model.NTSResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	resp, _, err := exchange(ctx, addr, o, ProbeAEADs)
	if err != nil {
		return nil, err
	}
	r := &model.NTSResult{NTPServer: resp.server, NTPPort: resp.port, Cookies: len(resp.cookies)}
	for _, p := range resp.nextProtos {
		if p == protoNTPv4 {
			r.NextProtocols = append(r.NextProtocols, "NTPv4")
		} else {
			r.NextProtocols = append(r.NextProtocols, "protocol "+strconv.Itoa(int(p)))
		}
	}
	if len(resp.aead) > 0 {
		r.AEAD = AEADName(resp.aead[0])
	}
	if len(resp.cookies) > 0 {
		r.CookieSize = len(resp.cookies[0])
	}
	if resp.errCode != nil {
		r.Error = errorName(*resp.errCode)
	}
	if resp.warnCode != nil {
		r.Warning = "warning " + strconv.Itoa(int(*resp.warnCode))
	}
	// Which AEAD algorithms does the server accept? (One request each.)
	for _, id := range ProbeAEADs {
		if ctx.Err() != nil {
			break
		}
		resp, _, err := exchange(ctx, addr, o, []uint16{id})
		if err == nil && resp.errCode == nil && len(resp.aead) == 1 && resp.aead[0] == id {
			r.AEADSupported = append(r.AEADSupported, AEADName(id))
		}
	}
	return r, nil
}
