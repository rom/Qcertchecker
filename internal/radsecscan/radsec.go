// Package radsecscan checks the parts of RADIUS over TLS (RadSec, RFC 6614;
// TCP 2083) that a general TLS scan does not: whether the server demands a
// client certificate (mutual authentication is mandatory) and which CAs it
// accepts, and whether it supports RADIUS/1.1 (RFC 9765, ALPN
// "radius/1.1"), which drops the MD5-based RADIUS authenticators inside
// the TLS tunnel. No RADIUS packet is sent and no certificate is offered.
package radsecscan

import (
	"context"
	"crypto/tls"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net"
	"strconv"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// ALPN11 is the RADIUS/1.1 application protocol (RFC 9765).
const ALPN11 = "radius/1.1"

// Options configure a scan.
type Options struct {
	Timeout time.Duration
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	SNI     string
}

func handshake(ctx context.Context, addr string, o Options, alpn []string) (requested bool, cas []string, alpnSeen string, err error) {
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
		return
	}
	defer c.Close()
	cfg := &tls.Config{ServerName: o.SNI, InsecureSkipVerify: true, NextProtos: alpn, // the chain is verified by the TLS scan
		GetClientCertificate: func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			requested = true
			for _, raw := range cri.AcceptableCAs {
				var rdn pkix.RDNSequence
				if _, err := asn1.Unmarshal(raw, &rdn); err == nil {
					var n pkix.Name
					n.FillFromRDNSequence(&rdn)
					cas = append(cas, n.String())
				}
			}
			return &tls.Certificate{}, nil // offer none
		},
		// Capture ALPN before a TLS 1.2 server aborts on the missing
		// client certificate.
		VerifyConnection: func(cs tls.ConnectionState) error {
			alpnSeen = cs.NegotiatedProtocol
			return nil
		}}
	tc := tls.Client(c, cfg)
	tc.SetDeadline(time.Now().Add(o.Timeout))
	err = tc.HandshakeContext(ctx)
	if err == nil {
		// In TLS 1.3 the server rejects the missing certificate only after
		// the client's Finished; read once so a certificate_required alert
		// is not mistaken for acceptance.
		tc.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		if _, rerr := tc.Read(b[:]); rerr != nil && !isTimeout(rerr) {
			err = rerr
		}
	}
	return
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// Scan checks client-certificate enforcement and RADIUS/1.1 support.
func Scan(ctx context.Context, host string, port int, o Options) (*model.RadSecResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	requested, cas, _, err := handshake(ctx, addr, o, nil)
	if err != nil && !requested {
		if ne, ok := err.(net.Error); ok && !ne.Timeout() {
			return nil, err
		}
	}
	res := &model.RadSecResult{ClientCertRequested: requested, AcceptableCAs: cas}
	if !requested && err == nil {
		// Accepted without a client certificate.
		res.ClientCertRequested = false
	}
	_, _, alpn, _ := handshake(ctx, addr, o, []string{ALPN11})
	res.RADIUS11 = alpn == ALPN11
	return res, nil
}
