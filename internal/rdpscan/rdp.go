// Package rdpscan probes an RDP server's security-layer negotiation
// ([MS-RDPBCGR] 2.2.1.1/2.2.1.2): which of standard RDP security, TLS,
// CredSSP (NLA), RDSTLS and CredSSP with early user authorisation it
// accepts. Each probe is one X.224 Connection Request; no session is
// established.
package rdpscan

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// Requested-protocol flags.
const (
	ProtoRDP      = 0x00
	ProtoSSL      = 0x01
	ProtoHybrid   = 0x02
	ProtoRDSTLS   = 0x04
	ProtoHybridEx = 0x08
)

var protocols = []struct {
	flag uint32
	name string
}{
	{ProtoRDP, "Standard RDP security"},
	{ProtoSSL, "TLS"},
	{ProtoHybrid, "CredSSP (NLA)"},
	{ProtoHybridEx, "CredSSP with early user auth"},
	{ProtoRDSTLS, "RDSTLS"},
}

var failureCodes = map[uint32]string{
	1: "SSL_REQUIRED_BY_SERVER",
	2: "SSL_NOT_ALLOWED_BY_SERVER",
	3: "SSL_CERT_NOT_ON_SERVER",
	4: "INCONSISTENT_FLAGS",
	5: "HYBRID_REQUIRED_BY_SERVER",
	6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER",
}

// Options configure a scan.
type Options struct {
	Timeout time.Duration
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// negotiate sends one Connection Request asking for exactly flag and
// returns (selected protocol, failure code, error). A server that does not
// support negotiation at all returns selected=0 with ok=false.
func negotiate(ctx context.Context, addr string, flag uint32, o Options) (selected uint32, failure uint32, negotiated bool, err error) {
	dctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	var c net.Conn
	if o.Dial != nil {
		c, err = o.Dial(dctx, "tcp", addr)
	} else {
		var d net.Dialer
		c, err = d.DialContext(dctx, "tcp", addr)
	}
	if err != nil {
		return 0, 0, false, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(o.Timeout))
	// TPKT + X.224 CR (cookie omitted) + RDP_NEG_REQ.
	req := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x08, 0x00, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(req[15:], flag)
	if _, err := c.Write(req); err != nil {
		return 0, 0, false, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return 0, 0, false, err
	}
	if hdr[0] != 3 {
		return 0, 0, false, errors.New("not an RDP server (no TPKT header)")
	}
	n := int(binary.BigEndian.Uint16(hdr[2:]))
	if n < 11 || n > 1024 {
		return 0, 0, false, fmt.Errorf("unexpected TPKT length %d", n)
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(c, body); err != nil {
		return 0, 0, false, err
	}
	if body[1]&0xf0 != 0xd0 {
		return 0, 0, false, errors.New("not an X.224 Connection Confirm")
	}
	if len(body) < 15 {
		return 0, 0, false, nil // legacy server: standard RDP security only
	}
	neg := body[7:]
	v := binary.LittleEndian.Uint32(neg[4:8])
	switch neg[0] {
	case 0x02:
		return v, 0, true, nil
	case 0x03:
		return 0, v, true, nil
	}
	return 0, 0, false, fmt.Errorf("unknown negotiation response type %d", neg[0])
}

// Scan probes host:port.
func Scan(ctx context.Context, host string, port int, o Options) (*model.RDPResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	res := &model.RDPResult{}
	reachable := false
	var firstErr error
	for _, p := range protocols {
		sel, fail, negotiated, err := negotiate(ctx, addr, p.flag, o)
		rp := model.RDPProtocol{Name: p.name, Flag: p.flag}
		switch {
		case err != nil:
			rp.Detail = err.Error()
			if firstErr == nil {
				firstErr = err
			}
		case !negotiated:
			reachable = true
			rp.Supported = p.flag == ProtoRDP
			rp.Detail = "server does not support security negotiation (legacy RDP)"
		case fail != 0:
			reachable = true
			rp.Detail = "refused: " + failureCodes[fail]
			if rp.Detail == "refused: " {
				rp.Detail = fmt.Sprintf("refused (code %d)", fail)
			}
		default:
			reachable = true
			rp.Supported = sel == p.flag
			if !rp.Supported {
				rp.Detail = fmt.Sprintf("server selected 0x%x instead", sel)
			}
		}
		res.Protocols = append(res.Protocols, rp)
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
	}
	if !reachable {
		return nil, firstErr
	}
	sup := map[uint32]bool{}
	for _, p := range res.Protocols {
		sup[p.Flag] = p.Supported
	}
	res.StandardSecurity = sup[ProtoRDP]
	res.NLARequired = !sup[ProtoRDP] && !sup[ProtoSSL] && (sup[ProtoHybrid] || sup[ProtoHybridEx])
	return res, nil
}

// TLSCapable reports whether a TLS handshake can follow negotiation.
func TLSCapable(r *model.RDPResult) bool {
	for _, p := range r.Protocols {
		if p.Supported && p.Flag != ProtoRDP {
			return true
		}
	}
	return false
}
