package quicscan

import (
	"crypto/tls"
	"encoding/hex"
	"testing"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// RFC 9001 Appendix A.
func TestRFC9001Vectors(t *testing.T) {
	c, s := initialKeys(unhex("8394c8f03e515708"))
	if hex.EncodeToString(c.iv) != "fa044b2f42a3fd3b46fb255c" || hex.EncodeToString(s.iv) != "0ac1493ca1905853b0bba03e" {
		t.Fatalf("initial ivs %x %x", c.iv, s.iv)
	}
	// Client Initial header protection sample (A.2).
	if m := c.hp(unhex("d1b1c98dd7689fb8ec11d242b123dc9b")); hex.EncodeToString(m) != "437b9aec36" {
		t.Errorf("client hp mask %x", m)
	}
	// ChaCha20-Poly1305 short header packet (A.5).
	k, err := newKeys(tls.TLS_CHACHA20_POLY1305_SHA256, unhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(k.iv) != "e0459b3474bdd0e44a41c144" {
		t.Fatalf("chacha iv %x", k.iv)
	}
	ct := k.aead.Seal(nil, k.nonce(654360564), []byte{1}, unhex("4200bff4"))
	if hex.EncodeToString(ct) != "655e5cd55c41f69080575d7999c25a5bfb" {
		t.Errorf("chacha payload %x", ct)
	}
	if m := k.hp(unhex("5e5cd55c41f69080575d7999c25a5bfb")); hex.EncodeToString(m) != "aefefe7d03" {
		t.Errorf("chacha hp mask %x", m)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	c, _ := initialKeys([]byte("12345678"))
	pkt := sealLong(typeInitial, c, 1, []byte("dcid0001"), []byte("scid"), []byte("tok"), 7, []byte{0x06, 0x00, 0x03, 'a', 'b', 'c'})
	h, rest, err := parseLong(append(pkt, 0x40, 1, 2))
	if err != nil || len(rest) != 3 || string(h.token) != "tok" || string(h.dcid) != "dcid0001" {
		t.Fatalf("%v %q", err, rest)
	}
	pn, pt, err := h.open(c)
	if err != nil || pn != 7 || string(pt[3:6]) != "abc" {
		t.Fatalf("%v %d %x", err, pn, pt)
	}
	for _, v := range []uint64{0, 63, 64, 16383, 16384, 1 << 30, 1 << 40} {
		b := appendVarint(nil, v)
		got, n, err := readVarint(b)
		if err != nil || got != v || n != len(b) {
			t.Errorf("varint %d", v)
		}
	}
}
