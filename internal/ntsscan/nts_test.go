package ntsscan

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/http/httptest"
	"testing"
	"time"
)

// fakeKE is an NTS-KE server built on crypto/tls (TLS 1.3, ALPN ntske/1).
func fakeKE(t *testing.T, supported []uint16, alpn string) int {
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	cert := srv.TLS.Certificates
	srv.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert, NextProtos: []string{alpn}, MinVersion: tls.VersionTLS13})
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
				req, err := readResponse(c) // same record format
				if err != nil {
					return
				}
				var out bytes.Buffer
				if len(req.nextProtos) != 1 || req.nextProtos[0] != protoNTPv4 {
					out.Write(record(recError, true, u16s(1)))
					out.Write(record(recEnd, true, nil))
					c.Write(out.Bytes())
					return
				}
				chosen := uint16(0)
				for _, a := range req.aead {
					for _, s := range supported {
						if a == s && chosen == 0 {
							chosen = a
						}
					}
				}
				if chosen == 0 {
					out.Write(record(recError, true, u16s(1)))
					out.Write(record(recEnd, true, nil))
					c.Write(out.Bytes())
					return
				}
				out.Write(record(recNextProto, true, u16s(protoNTPv4)))
				out.Write(record(recAEAD, true, u16s(chosen)))
				for i := 0; i < 8; i++ {
					out.Write(record(recCookie, false, bytes.Repeat([]byte{byte(i)}, 100)))
				}
				out.Write(record(recServer, true, []byte("ntp1.example")))
				out.Write(record(recPort, true, binary.BigEndian.AppendUint16(nil, 4123)))
				out.Write(record(recEnd, true, nil))
				c.Write(out.Bytes())
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestNTSKE(t *testing.T) {
	ctx := context.Background()
	o := Options{Timeout: 3 * time.Second, SNI: "example.com"}
	r, err := Scan(ctx, "127.0.0.1", fakeKE(t, []uint16{15, 30}, ALPN), o)
	if err != nil {
		t.Fatal(err)
	}
	if r.AEAD != "AEAD_AES_SIV_CMAC_256" || r.Cookies != 8 || r.CookieSize != 100 || r.NTPServer != "ntp1.example" || r.NTPPort != 4123 ||
		len(r.NextProtocols) != 1 || r.NextProtocols[0] != "NTPv4" {
		t.Fatalf("%+v", r)
	}
	if len(r.AEADSupported) != 2 || r.AEADSupported[1] != "AEAD_AES_128_GCM_SIV" {
		t.Errorf("supported %v", r.AEADSupported)
	}
	// A TLS server that is not an NTS-KE server.
	if _, err := Scan(ctx, "127.0.0.1", fakeKE(t, []uint16{15}, "h2"), o); err == nil {
		t.Error("non-NTS server accepted")
	}
}
