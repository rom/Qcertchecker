package ovpnscan

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"net"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// fakeServer runs an OpenVPN-style control channel over UDP and feeds the
// carried bytes to a real crypto/tls server.
func fakeServer(t *testing.T, cfg *tls.Config) int {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	type session struct {
		sid, remote []byte
		in          chan []byte
		pid         uint32
		mu          sync.Mutex
	}
	sessions := map[string]*session{}
	var mu sync.Mutex
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			p, err := decode(append([]byte(nil), buf[:n]...))
			if err != nil {
				continue
			}
			mu.Lock()
			s := sessions[addr.String()]
			mu.Unlock()
			switch p.op {
			case opHardResetClient2:
				sid := make([]byte, 8)
				rand.Read(sid)
				srvSide, cliSide := net.Pipe()
				s = &session{sid: sid, remote: append([]byte(nil), p.sid...), in: make(chan []byte, 64), pid: 1}
				go func(in chan []byte) { // ordered delivery into the TLS server
					for b := range in {
						cliSide.Write(b)
					}
				}(s.in)
				mu.Lock()
				sessions[addr.String()] = s
				mu.Unlock()
				pc.WriteTo(encode(opHardResetServer2, sid, []uint32{0}, s.remote, 0, nil), addr)
				go tls.Server(srvSide, cfg).Handshake()
				go func(s *session, addr net.Addr) {
					b := make([]byte, 900)
					for {
						k, err := cliSide.Read(b)
						if err != nil {
							return
						}
						s.mu.Lock()
						pc.WriteTo(encode(opControlV1, s.sid, nil, nil, s.pid, b[:k]), addr)
						s.pid++
						s.mu.Unlock()
					}
				}(s, addr)
			case opControlV1:
				if s != nil {
					s.mu.Lock()
					pc.WriteTo(encode(opAckV1, s.sid, []uint32{p.pid}, s.remote, 0, nil), addr)
					s.mu.Unlock()
					s.in <- p.payload
				}
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestTLSThroughControlChannel(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	cfg := srv.TLS.Clone()
	srv.Close()
	port := fakeServer(t, cfg)
	if err := Probe(context.Background(), "127.0.0.1", port, "udp", 2*time.Second, nil); err != nil {
		t.Fatalf("probe: %v", err)
	}
	c, err := Dialer("127.0.0.1", port, "udp", 2*time.Second, nil)(context.Background(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS over control channel: %v", err)
	}
	if len(tc.ConnectionState().PeerCertificates) == 0 {
		t.Fatal("no certificate")
	}
}

func TestHMACProtectedServer(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0") // drops everything, like tls-auth
	defer pc.Close()
	err := Probe(context.Background(), "127.0.0.1", pc.LocalAddr().(*net.UDPAddr).Port, "udp", 300*time.Millisecond, nil)
	if err != ErrNoReset {
		t.Fatalf("got %v", err)
	}
}
