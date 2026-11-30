package tlsscan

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

// fakeSMTP accepts SMTP STARTTLS and then hands the socket to crypto/tls.
func fakeSMTP(t *testing.T) int {
	t.Helper()
	cert := httptest.NewTLSServer(nil)
	cfg := cert.TLS.Clone()
	cert.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				c.Write([]byte("220 mx.example ESMTP\r\n"))
				for {
					l, err := br.ReadString('\n')
					if err != nil {
						return
					}
					switch {
					case strings.HasPrefix(l, "EHLO"):
						c.Write([]byte("250-mx.example\r\n250-SIZE 1000\r\n250 STARTTLS\r\n"))
					case strings.HasPrefix(l, "STARTTLS"):
						c.Write([]byte("220 go ahead\r\n"))
						tls.Server(c, cfg).Handshake()
						return
					default:
						c.Write([]byte("500 what\r\n"))
					}
				}
			}(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestStartTLSSMTP(t *testing.T) {
	port := fakeSMTP(t)
	res, err := New("127.0.0.1", "", port, Options{StartTLS: "smtp", Timeout: 3 * time.Second, Quick: true}).Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.StartTLS != "smtp" || len(res.Chains) == 0 {
		t.Fatalf("%+v", res)
	}
	ok := false
	for _, p := range res.Protocols {
		if p.Name == "TLS 1.3" && p.Supported {
			ok = true
		}
	}
	if !ok {
		t.Fatal("TLS 1.3 over STARTTLS not detected")
	}
}

func TestStartTLSRefused(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("220 hi\r\n"))
			bufio.NewReader(c).ReadString('\n')
			c.Write([]byte("250 no tls here\r\n"))
			c.Close()
		}
	}()
	_, err := New("127.0.0.1", "", l.Addr().(*net.TCPAddr).Port, Options{StartTLS: "smtp", Timeout: 2 * time.Second}).Scan(context.Background())
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("expected STARTTLS error, got %v", err)
	}
}
