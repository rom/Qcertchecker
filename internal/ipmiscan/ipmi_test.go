package ipmiscan

import (
	"context"
	"net"
	"testing"
	"time"
)

func response(auth, flags, ext byte, oem [3]byte) []byte {
	hdr := []byte{0x81, 0x07 << 2} // rqAddr, netFn App response
	body := []byte{0x20, 0x00, 0x38, 0x00, 0x01, auth, flags, ext, oem[0], oem[1], oem[2], 0x00}
	msg := append(append(hdr, checksum(hdr)), body...)
	msg = append(msg, checksum(body))
	b := []byte{0x06, 0x00, 0xff, 0x07, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, byte(len(msg))}
	return append(b, msg...)
}

func TestRequest(t *testing.T) {
	r := Request()
	// RMCP header, session header, message length, then the IPMI message
	// whose two checksums must make each part sum to zero.
	if r[0] != 0x06 || r[3] != 0x07 || int(r[13]) != len(r)-14 {
		t.Fatalf("% x", r)
	}
	msg := r[14:]
	if (msg[0]+msg[1]+msg[2]) != 0 || msg[5] != 0x38 || msg[6] != 0x8e {
		t.Fatalf("% x", msg)
	}
	var s byte
	for _, x := range msg[3:] {
		s += x
	}
	if s != 0 {
		t.Fatal("body checksum")
	}
}

func TestParse(t *testing.T) {
	r, err := Parse(response(0x97, 0x07, 0x03, [3]byte{0x7c, 0x2a, 0x00}))
	if err != nil {
		t.Fatal(err)
	}
	if !r.IPMI20 || !r.IPMI15 || !r.AnonymousLogin || !r.NullUsers || r.Vendor != "Supermicro" || len(r.AuthTypes) != 4 || r.KGSet {
		t.Fatalf("%+v", r)
	}
	r, err = Parse(response(0x80, 0x34, 0x02, [3]byte{}))
	if err != nil || r.IPMI15 || !r.IPMI20 || r.AnonymousLogin || !r.PerMessageAuthDisabled || !r.KGSet || !r.NonNullUsers || len(r.AuthTypes) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := Parse([]byte{1, 2, 3}); err == nil {
		t.Error("garbage accepted")
	}
}

func TestScan(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		n, addr, err := pc.ReadFrom(buf)
		if err == nil && n > 20 && buf[14+5] == 0x38 {
			pc.WriteTo(response(0x84, 0x04, 0x03, [3]byte{0xa2, 0x02, 0x00}), addr)
		}
	}()
	r, err := Scan(context.Background(), "127.0.0.1", pc.LocalAddr().(*net.UDPAddr).Port, Options{Timeout: 2 * time.Second})
	if err != nil || !r.IPMI20 || r.Vendor != "Dell (iDRAC)" || len(r.AuthTypes) != 1 || r.AuthTypes[0] != "MD5" {
		t.Fatalf("%+v %v", r, err)
	}
	closed, _ := net.ListenPacket("udp", "127.0.0.1:0")
	port := closed.LocalAddr().(*net.UDPAddr).Port
	closed.Close()
	if _, err := Scan(context.Background(), "127.0.0.1", port, Options{Timeout: time.Second}); err == nil {
		t.Error("closed port")
	}
}
