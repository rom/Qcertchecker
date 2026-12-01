package radsecscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http/httptest"
	"testing"
	"time"
)

func fakeRadSec(t *testing.T, auth tls.ClientAuthType, alpn []string, maxVer uint16) int {
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	certs := srv.TLS.Certificates
	srv.Close()
	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(certs[0].Certificate[0])
	pool.AddCert(leaf)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: certs, ClientAuth: auth, ClientCAs: pool, NextProtos: alpn, MaxVersion: maxVer})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				c.(*tls.Conn).Handshake()
				c.Read(make([]byte, 1))
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestRadSec(t *testing.T) {
	ctx := context.Background()
	o := Options{Timeout: 3 * time.Second}
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		r, err := Scan(ctx, "127.0.0.1", fakeRadSec(t, tls.RequireAndVerifyClientCert, []string{ALPN11}, v), o)
		if err != nil || !r.ClientCertRequested || len(r.AcceptableCAs) != 1 || r.AcceptableCAs[0] != "O=Acme Co" || !r.RADIUS11 {
			t.Fatalf("tls %x: %+v %v", v, r, err)
		}
	}
	r, err := Scan(ctx, "127.0.0.1", fakeRadSec(t, tls.NoClientCert, nil, 0), o)
	if err != nil || r.ClientCertRequested || r.RADIUS11 {
		t.Fatalf("no client auth: %+v %v", r, err)
	}
}
