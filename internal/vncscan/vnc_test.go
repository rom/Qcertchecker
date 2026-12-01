package vncscan

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func fakeVNC(t *testing.T, version string, types []byte, sub []uint32) int {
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
				c.SetDeadline(time.Now().Add(3 * time.Second))
				c.Write([]byte(version))
				buf := make([]byte, 12)
				if _, err := c.Read(buf); err != nil {
					return
				}
				if string(buf) == "RFB 003.003\n" {
					c.Write(binary.BigEndian.AppendUint32(nil, uint32(types[0])))
					return
				}
				c.Write(append([]byte{byte(len(types))}, types...))
				sel := make([]byte, 1)
				if _, err := c.Read(sel); err != nil || sel[0] != 19 {
					return
				}
				c.Write([]byte{0, 2})
				v := make([]byte, 2)
				c.Read(v)
				out := []byte{0, byte(len(sub))}
				for _, s := range sub {
					out = binary.BigEndian.AppendUint32(out, s)
				}
				c.Write(out)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestVNC(t *testing.T) {
	ctx := context.Background()
	o := Options{Timeout: 2 * time.Second}
	r, err := Scan(ctx, "127.0.0.1", fakeVNC(t, "RFB 003.008\n", []byte{1, 2, 19}, []uint32{256, 257, 262}), o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Version != "3.8" || len(r.Security) != 5 || r.Security[0].Rating != NoAuth || r.Security[1].Rating != Cleartext ||
		r.Security[2].Name != "VeNCrypt Plain (clear-text password)" || r.Security[4].Rating != CertTLS {
		t.Fatalf("%+v", r)
	}
	r, err = Scan(ctx, "127.0.0.1", fakeVNC(t, "RFB 003.003\n", []byte{2}, nil), o)
	if err != nil || r.Version != "3.3" || len(r.Security) != 1 || r.Security[0].ID != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		c, _ := ln.Accept()
		c.Write([]byte("SSH-2.0-x\r\n"))
		c.Close()
	}()
	if _, err := Scan(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, o); err == nil {
		t.Error("non-VNC accepted")
	}
	ln.Close()
}
