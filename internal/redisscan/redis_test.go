package redisscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type peek struct {
	net.Conn
	r *bufio.Reader
}

func (p peek) Read(b []byte) (int, error) { return p.r.Read(b) }

// fakeRedis: plain and/or TLS; password set or not; client certs.
func fakeRedis(t *testing.T, plain, withTLS, password, clientCert bool, info string) int {
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	certs := srv.TLS.Certificates
	srv.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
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
				br := bufio.NewReader(c)
				first, err := br.Peek(1)
				if err != nil {
					return
				}
				var conn net.Conn = peek{c, br}
				if first[0] == 0x16 {
					if !withTLS {
						return
					}
					cfg := &tls.Config{Certificates: certs}
					if clientCert {
						cfg.ClientAuth = tls.RequireAnyClientCert
					}
					tc := tls.Server(conn, cfg)
					if tc.Handshake() != nil {
						return
					}
					conn = tc
				} else if !plain {
					return
				}
				r := bufio.NewReader(conn)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if !strings.HasPrefix(line, "*") {
						continue
					}
					var args []string
					n := int(line[1] - '0')
					for i := 0; i < n; i++ {
						r.ReadString('\n')
						a, _ := r.ReadString('\n')
						args = append(args, strings.TrimSpace(a))
					}
					switch {
					case password:
						conn.Write([]byte("-NOAUTH Authentication required.\r\n"))
					case args[0] == "PING":
						conn.Write([]byte("+PONG\r\n"))
					case args[0] == "INFO":
						conn.Write([]byte("$" + itoa(len(info)) + "\r\n" + info + "\r\n"))
					}
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func itoa(i int) string {
	s := ""
	for {
		s = string(rune('0'+i%10)) + s
		i /= 10
		if i == 0 {
			return s
		}
	}
}

func TestRedis(t *testing.T) {
	ctx := context.Background()
	o := Options{Timeout: 2 * time.Second}
	info := "# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\n"
	r, err := Scan(ctx, "127.0.0.1", fakeRedis(t, true, false, false, false, info), o)
	if err != nil || r.TLS || !r.Plaintext || r.AuthRequired == nil || *r.AuthRequired || r.Version != "7.2.4" || r.Server != "Redis" || r.Mode != "standalone" {
		t.Fatalf("open: %+v %v", r, err)
	}
	r, err = Scan(ctx, "127.0.0.1", fakeRedis(t, false, true, true, true, ""), o)
	if err != nil || !r.TLS || r.Plaintext || !r.ClientCertRequested {
		t.Fatalf("tls+client cert: %+v %v", r, err)
	}
	r, err = Scan(ctx, "127.0.0.1", fakeRedis(t, true, true, true, false, ""), o)
	if err != nil || !r.TLS || !r.Plaintext || r.AuthRequired == nil || !*r.AuthRequired || r.Version != "" {
		t.Fatalf("both+password: %+v %v", r, err)
	}
	r, err = Scan(ctx, "127.0.0.1", fakeRedis(t, true, false, false, false, "valkey_version:8.0.1\r\nserver_name:valkey\r\n"), o)
	if err != nil || r.Server != "Valkey" || r.Version != "8.0.1" {
		t.Fatalf("valkey: %+v %v", r, err)
	}
}
