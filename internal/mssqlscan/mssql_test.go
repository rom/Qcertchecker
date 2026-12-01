package mssqlscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/http/httptest"
	"testing"
	"time"
)

type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (p peekConn) Read(b []byte) (int, error) { return p.r.Read(b) }

// fakeSQL answers PRELOGIN like SQL Server and runs a real crypto/tls
// server inside TDS packets; tds8 also accepts TLS-first connections.
func fakeSQL(t *testing.T, encrypt byte, tds8, strict bool) int {
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	certs := srv.TLS.Certificates
	srv.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				first, err := br.Peek(1)
				if err != nil {
					return
				}
				pc := peekConn{c, br}
				if first[0] == 0x16 { // TLS first: TDS 8.0
					if !tds8 {
						return
					}
					tc := tls.Server(pc, &tls.Config{Certificates: certs, NextProtos: []string{ALPN8}})
					tc.Handshake()
					return
				}
				if strict {
					return
				}
				_, _, p, err := readPacket(pc)
				if err != nil {
					return
				}
				opts, err := parsePrelogin(p)
				if err != nil {
					return
				}
				// Reply: version 16.0.1000, our encryption setting, MARS off.
				type o struct {
					tok  byte
					data []byte
				}
				enc := encrypt
				if enc == EncryptOff && opts[optEncryption][0] == EncryptOn {
					enc = EncryptOn
				}
				list := []o{{optVersion, []byte{16, 0, 0x03, 0xe8, 0, 0}}, {optEncryption, []byte{enc}}, {optMARS, []byte{0}}}
				off := len(list)*5 + 1
				var hdr, data []byte
				for _, x := range list {
					hdr = append(hdr, x.tok)
					hdr = binary.BigEndian.AppendUint16(hdr, uint16(off+len(data)))
					hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(x.data)))
					data = append(data, x.data...)
				}
				c.Write(packet(pktReply, 1, append(append(hdr, optTerminator), data...)))
				if enc == EncryptNotSup || opts[optEncryption][0] != EncryptOn {
					return
				}
				tc := tls.Server(&tdsConn{Conn: pc}, &tls.Config{Certificates: certs, MaxVersion: tls.VersionTLS12})
				tc.Handshake()
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestPreloginAndTLS(t *testing.T) {
	ctx := context.Background()
	o := Options{Timeout: 3 * time.Second}
	port := fakeSQL(t, EncryptReq, false, false)
	r, err := Scan(ctx, "127.0.0.1", port, o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Product != "SQL Server 2022" || r.Version != "16.0.1000" || r.EncryptionCode != EncryptReq || r.TDS8 {
		t.Fatalf("%+v", r)
	}
	// TLS through TDS PRELOGIN packets with crypto/tls on both ends.
	c, err := Dialer("127.0.0.1", port, o)(ctx, "tcp", "")
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil || tc.ConnectionState().Version != tls.VersionTLS12 || len(tc.ConnectionState().PeerCertificates) == 0 {
		t.Fatalf("tls via tds: %v", err)
	}
	tc.Close()
}

func TestEncryptionModes(t *testing.T) {
	ctx := context.Background()
	o := Options{Timeout: 2 * time.Second}
	r, err := Scan(ctx, "127.0.0.1", fakeSQL(t, EncryptNotSup, false, false), o)
	if err != nil || r.EncryptionCode != EncryptNotSup {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := Dialer("127.0.0.1", fakeSQL(t, EncryptNotSup, false, false), o)(ctx, "tcp", ""); err == nil {
		t.Error("TLS dial against ENCRYPT_NOT_SUP")
	}
	r, err = Scan(ctx, "127.0.0.1", fakeSQL(t, EncryptOff, true, false), o)
	if err != nil || r.EncryptionCode != EncryptOff || !r.TDS8 || r.StrictOnly {
		t.Fatalf("tds8: %+v %v", r, err)
	}
	r, err = Scan(ctx, "127.0.0.1", fakeSQL(t, EncryptReq, true, true), o)
	if err != nil || !r.StrictOnly {
		t.Fatalf("strict: %+v %v", r, err)
	}
}
