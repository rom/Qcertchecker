package wgscan

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net"
	"testing"
	"time"

	"github.com/rom/qcertchecker/internal/xcrypto"
)

// responder is a minimal WireGuard responder written from the protocol
// description (whitepaper §5.4), independent of initiation(); the
// initiator was also checked against a Python implementation.
func responder(t *testing.T, srv *ecdh.PrivateKey, client []byte, psk []byte) int {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	if psk == nil {
		psk = make([]byte, 32)
	}
	curve := ecdh.X25519()
	spub := srv.PublicKey().Bytes()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			m := buf[:n]
			if n != 148 || m[0] != 1 || !bytes.Equal(xcrypto.BLAKE2s(16, xcrypto.Hash([]byte(labelMAC1), spub), m[:116]), m[116:132]) {
				continue
			}
			C := xcrypto.Hash([]byte(construction))
			H := xcrypto.Hash(xcrypto.Hash(C, []byte(identifier)), spub)
			e := m[8:40]
			C = kdf(C, e, 1)[0]
			H = xcrypto.Hash(H, e)
			ep, _ := curve.NewPublicKey(e)
			dh, _ := srv.ECDH(ep)
			k := kdf(C, dh, 2)
			C = k[0]
			st, err := xcrypto.Open(k[1], nonce(0), m[40:88], H)
			if err != nil || !bytes.Equal(st, client) {
				continue // unknown peer: silence
			}
			H = xcrypto.Hash(H, m[40:88])
			sp, _ := curve.NewPublicKey(st)
			dh, _ = srv.ECDH(sp)
			k = kdf(C, dh, 2)
			C = k[0]
			if _, err := xcrypto.Open(k[1], nonce(0), m[88:116], H); err != nil {
				continue
			}
			H = xcrypto.Hash(H, m[88:116])
			er, _ := curve.GenerateKey(rand.Reader)
			erp := er.PublicKey().Bytes()
			C = kdf(C, erp, 1)[0]
			H = xcrypto.Hash(H, erp)
			dh, _ = er.ECDH(ep)
			C = kdf(C, dh, 1)[0]
			dh, _ = er.ECDH(sp)
			C = kdf(C, dh, 1)[0]
			k = kdf(C, psk, 3)
			H = xcrypto.Hash(H, k[1])
			r := append([]byte{2, 0, 0, 0, 9, 9, 9, 9}, m[4:8]...)
			r = append(r, erp...)
			r = append(r, xcrypto.Seal(k[2], nonce(0), nil, H)...)
			r = append(r, make([]byte, 32)...)
			pc.WriteTo(r, addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestHandshake(t *testing.T) {
	curve := ecdh.X25519()
	srv, _ := curve.GenerateKey(rand.Reader)
	cli, _ := curve.GenerateKey(rand.Reader)
	psk := make([]byte, 32)
	rand.Read(psk)
	b64 := base64.StdEncoding.EncodeToString
	conf := func(withPSK []byte) *Config {
		text := "[Interface]\nPrivateKey = " + b64(cli.Bytes()) + " # client\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = " + b64(srv.PublicKey().Bytes()) + "\nEndpoint = vpn.example:51820\n"
		if withPSK != nil {
			text += "PresharedKey = " + b64(withPSK) + "\n"
		}
		c, err := ParseConfig(text)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ctx := context.Background()
	o := Options{Timeout: 2 * time.Second}

	o.Config = conf(nil)
	r, err := Scan(ctx, "127.0.0.1", responder(t, srv, cli.PublicKey().Bytes(), nil), o)
	if err != nil || !r.HandshakeOK || r.PSK {
		t.Fatalf("no psk: %+v %v", r, err)
	}
	o.Config = conf(psk)
	r, err = Scan(ctx, "127.0.0.1", responder(t, srv, cli.PublicKey().Bytes(), psk), o)
	if err != nil || !r.HandshakeOK || !r.PSK || o.Config.Endpoint != "vpn.example:51820" {
		t.Fatalf("psk: %+v %v", r, err)
	}
	wrong := make([]byte, 32)
	o.Config = conf(wrong)
	r, _ = Scan(ctx, "127.0.0.1", responder(t, srv, cli.PublicKey().Bytes(), psk), o)
	if r.HandshakeOK || r.State != "bad response" {
		t.Fatalf("wrong psk: %+v", r)
	}
	// Not a configured peer: silence.
	other, _ := curve.GenerateKey(rand.Reader)
	o.Config = conf(nil)
	o.Timeout = 300 * time.Millisecond
	r, _ = Scan(ctx, "127.0.0.1", responder(t, srv, other.PublicKey().Bytes(), nil), o)
	if r.State != "no response" {
		t.Fatalf("unknown peer: %+v", r)
	}
	// No config at all.
	o.Config = nil
	r, _ = Scan(ctx, "127.0.0.1", responder(t, srv, cli.PublicKey().Bytes(), nil), o)
	if r.State != "open|filtered" {
		t.Fatalf("anonymous: %+v", r)
	}
}

func TestClosedPort(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	r, err := Scan(context.Background(), "127.0.0.1", port, Options{Timeout: time.Second})
	if err != nil || r.State != "closed" {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestParseConfigErrors(t *testing.T) {
	if _, err := ParseConfig("[Interface]\nPrivateKey = abc\n"); err == nil {
		t.Error("bad key accepted")
	}
	if _, err := ParseConfig("[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"); err == nil {
		t.Error("missing private key accepted")
	}
}
