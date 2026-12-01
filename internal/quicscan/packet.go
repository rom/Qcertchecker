package quicscan

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"

	"github.com/rom/qcertchecker/internal/xcrypto"
)

// QUIC v1 initial salt (RFC 9001 §5.2).
var initialSaltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

// Long-header packet types (v1).
const (
	typeInitial   = 0
	typeHandshake = 2
	typeRetry     = 3
)

// ---------------------------------------------------------------------------
// variable-length integers (RFC 9000 §16)

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return append(b, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(b, byte(v>>56)|0xc0, byte(v>>48), byte(v>>40), byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

var errShort = errors.New("truncated QUIC data")

func readVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, errShort
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, errShort
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n, nil
}

// ---------------------------------------------------------------------------
// packet protection (RFC 9001 §5)

func expandLabel(h func() hash.Hash, secret []byte, label string, n int) []byte {
	info := []byte{byte(n >> 8), byte(n)}
	full := "tls13 " + label
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	out, err := hkdf.Expand(h, secret, string(info), n)
	if err != nil {
		panic(err)
	}
	return out
}

type keys struct {
	aead cipher.AEAD
	iv   []byte
	hp   func(sample []byte) []byte // 5-byte mask
}

type chachaAEAD struct{ key []byte }

func (c chachaAEAD) NonceSize() int { return 12 }
func (c chachaAEAD) Overhead() int  { return 16 }
func (c chachaAEAD) Seal(dst, nonce, pt, ad []byte) []byte {
	return append(dst, xcrypto.Seal(c.key, nonce, pt, ad)...)
}
func (c chachaAEAD) Open(dst, nonce, ct, ad []byte) ([]byte, error) {
	p, err := xcrypto.Open(c.key, nonce, ct, ad)
	if err != nil {
		return nil, err
	}
	return append(dst, p...), nil
}

func newKeys(suite uint16, secret []byte) (*keys, error) {
	var h func() hash.Hash = sha256.New
	keyLen := 16
	switch suite {
	case tls.TLS_AES_128_GCM_SHA256:
	case tls.TLS_AES_256_GCM_SHA384:
		h, keyLen = sha512.New384, 32
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		keyLen = 32
	default:
		return nil, fmt.Errorf("unsupported QUIC cipher suite 0x%04x", suite)
	}
	key := expandLabel(h, secret, "quic key", keyLen)
	k := &keys{iv: expandLabel(h, secret, "quic iv", 12)}
	hpKey := expandLabel(h, secret, "quic hp", keyLen)
	if suite == tls.TLS_CHACHA20_POLY1305_SHA256 {
		k.aead = chachaAEAD{key}
		k.hp = func(s []byte) []byte {
			return xcrypto.ChaCha20(hpKey, s[4:16], binary.LittleEndian.Uint32(s), make([]byte, 5))
		}
		return k, nil
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if k.aead, err = cipher.NewGCM(blk); err != nil {
		return nil, err
	}
	hpBlk, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	k.hp = func(s []byte) []byte {
		out := make([]byte, 16)
		hpBlk.Encrypt(out, s[:16])
		return out[:5]
	}
	return k, nil
}

func initialKeys(dcid []byte) (client, server *keys) {
	sec, err := hkdf.Extract(sha256.New, dcid, initialSaltV1)
	if err != nil {
		panic(err)
	}
	client, _ = newKeys(tls.TLS_AES_128_GCM_SHA256, expandLabel(sha256.New, sec, "client in", 32))
	server, _ = newKeys(tls.TLS_AES_128_GCM_SHA256, expandLabel(sha256.New, sec, "server in", 32))
	return
}

func (k *keys) nonce(pn uint64) []byte {
	n := append([]byte(nil), k.iv...)
	for i := 0; i < 8; i++ {
		n[len(n)-1-i] ^= byte(pn >> (8 * i))
	}
	return n
}

// sealLong builds a protected long-header packet with a 2-byte packet number.
func sealLong(typ byte, k *keys, version uint32, dcid, scid, token []byte, pn uint64, payload []byte) []byte {
	const pnLen = 2
	if len(payload) < 4 {
		payload = append(payload, make([]byte, 4-len(payload))...) // PADDING, so a sample exists
	}
	hdr := []byte{0xc0 | typ<<4 | (pnLen - 1)}
	hdr = binary.BigEndian.AppendUint32(hdr, version)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, byte(len(scid)))
	hdr = append(hdr, scid...)
	if typ == typeInitial {
		hdr = appendVarint(hdr, uint64(len(token)))
		hdr = append(hdr, token...)
	}
	length := pnLen + len(payload) + k.aead.Overhead()
	hdr = append(hdr, byte(length>>8)|0x40, byte(length)) // 2-byte varint
	pnOff := len(hdr)
	hdr = append(hdr, byte(pn>>8), byte(pn))
	pkt := k.aead.Seal(hdr, k.nonce(pn), payload, hdr)
	mask := k.hp(pkt[pnOff+4 : pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOff] ^= mask[1]
	pkt[pnOff+1] ^= mask[2]
	return pkt
}

// longHeader is a parsed (still protected) long-header packet.
type longHeader struct {
	typ        byte
	version    uint32
	dcid, scid []byte
	token      []byte // Initial and Retry
	pnOff      int    // offset of the packet number in raw
	raw        []byte // the whole packet (for Retry: everything)
	versions   []uint32
}

// parseLong splits one long-header packet off a datagram.
func parseLong(d []byte) (*longHeader, []byte, error) {
	if len(d) < 7 || d[0]&0x80 == 0 {
		return nil, nil, errors.New("not a long header")
	}
	h := &longHeader{version: binary.BigEndian.Uint32(d[1:5]), typ: (d[0] >> 4) & 3}
	p := 5
	l := int(d[p])
	if p+1+l > len(d) {
		return nil, nil, errShort
	}
	h.dcid = d[p+1 : p+1+l]
	p += 1 + l
	if p >= len(d) {
		return nil, nil, errShort
	}
	l = int(d[p])
	if p+1+l > len(d) {
		return nil, nil, errShort
	}
	h.scid = d[p+1 : p+1+l]
	p += 1 + l
	if h.version == 0 { // Version Negotiation
		for ; p+4 <= len(d); p += 4 {
			h.versions = append(h.versions, binary.BigEndian.Uint32(d[p:]))
		}
		h.raw = d
		return h, nil, nil
	}
	if h.typ == typeRetry {
		if len(d)-p < 16 {
			return nil, nil, errShort
		}
		h.token = d[p : len(d)-16]
		h.raw = d
		return h, nil, nil
	}
	if h.typ == typeInitial {
		tl, n, err := readVarint(d[p:])
		if err != nil || p+n+int(tl) > len(d) {
			return nil, nil, errShort
		}
		h.token = d[p+n : p+n+int(tl)]
		p += n + int(tl)
	}
	length, n, err := readVarint(d[p:])
	if err != nil || p+n+int(length) > len(d) {
		return nil, nil, errShort
	}
	p += n
	h.pnOff = p
	h.raw = d[:p+int(length)]
	return h, d[p+int(length):], nil
}

// open removes header protection and decrypts; it returns the packet
// number and the plaintext payload.
func (h *longHeader) open(k *keys) (uint64, []byte, error) {
	if h.pnOff+20 > len(h.raw) {
		return 0, nil, errShort
	}
	mask := k.hp(h.raw[h.pnOff+4 : h.pnOff+20])
	b0 := h.raw[0] ^ (mask[0] & 0x0f)
	pnLen := int(b0&3) + 1
	hdr := append([]byte(nil), h.raw[:h.pnOff+pnLen]...)
	hdr[0] = b0
	var pn uint64
	for i := 0; i < pnLen; i++ {
		hdr[h.pnOff+i] ^= mask[1+i]
		pn = pn<<8 | uint64(hdr[h.pnOff+i])
	}
	pt, err := k.aead.Open(nil, k.nonce(pn), h.raw[h.pnOff+pnLen:], hdr)
	return pn, pt, err
}
