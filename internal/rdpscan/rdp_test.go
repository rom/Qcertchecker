package rdpscan

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// fakeRDP answers negotiation requests: allowed flags are accepted,
// others refused with failure code fail.
func fakeRDP(t *testing.T, allowed map[uint32]bool, fail uint32) int {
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
				req := make([]byte, 19)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				flag := binary.LittleEndian.Uint32(req[15:])
				resp := []byte{0x03, 0, 0, 0x13, 0x0e, 0xd0, 0, 0, 0x12, 0x34, 0, 0x02, 0, 0x08, 0, 0, 0, 0, 0}
				if allowed[flag] {
					binary.LittleEndian.PutUint32(resp[15:], flag)
				} else {
					resp[11] = 0x03
					binary.LittleEndian.PutUint32(resp[15:], fail)
				}
				c.Write(resp)
			}(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestNLARequired(t *testing.T) {
	port := fakeRDP(t, map[uint32]bool{ProtoHybrid: true, ProtoHybridEx: true}, 5)
	r, err := Scan(context.Background(), "127.0.0.1", port, Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !r.NLARequired || r.StandardSecurity || !TLSCapable(r) {
		t.Fatalf("%+v", r)
	}
	if r.Protocols[0].Detail != "refused: HYBRID_REQUIRED_BY_SERVER" {
		t.Fatalf("%+v", r.Protocols[0])
	}
}

func TestLegacyAllowed(t *testing.T) {
	port := fakeRDP(t, map[uint32]bool{ProtoRDP: true, ProtoSSL: true, ProtoHybrid: true}, 2)
	r, err := Scan(context.Background(), "127.0.0.1", port, Options{Timeout: 2 * time.Second})
	if err != nil || r.NLARequired || !r.StandardSecurity {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestClosed(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	if _, err := Scan(context.Background(), "127.0.0.1", port, Options{Timeout: time.Second}); err == nil {
		t.Fatal("expected error")
	}
}
