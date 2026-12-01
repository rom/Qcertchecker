package xcrypto

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/big"
	"math/bits"
)

func chachaBlock(key []byte, counter uint32, nonce []byte) [64]byte {
	var s [16]uint32
	s[0], s[1], s[2], s[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	for i := 0; i < 8; i++ {
		s[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	s[12] = counter
	for i := 0; i < 3; i++ {
		s[13+i] = binary.LittleEndian.Uint32(nonce[4*i:])
	}
	x := s
	qr := func(a, b, c, d int) {
		x[a] += x[b]
		x[d] = bits.RotateLeft32(x[d]^x[a], 16)
		x[c] += x[d]
		x[b] = bits.RotateLeft32(x[b]^x[c], 12)
		x[a] += x[b]
		x[d] = bits.RotateLeft32(x[d]^x[a], 8)
		x[c] += x[d]
		x[b] = bits.RotateLeft32(x[b]^x[c], 7)
	}
	for i := 0; i < 10; i++ {
		qr(0, 4, 8, 12)
		qr(1, 5, 9, 13)
		qr(2, 6, 10, 14)
		qr(3, 7, 11, 15)
		qr(0, 5, 10, 15)
		qr(1, 6, 11, 12)
		qr(2, 7, 8, 13)
		qr(3, 4, 9, 14)
	}
	var out [64]byte
	for i := range x {
		binary.LittleEndian.PutUint32(out[4*i:], x[i]+s[i])
	}
	return out
}

// ChaCha20 XORs src with the ChaCha20 key stream (32-byte key, 12-byte
// nonce) starting at block counter.
func ChaCha20(key, nonce []byte, counter uint32, src []byte) []byte {
	dst := make([]byte, len(src))
	for i := 0; i < len(src); i += 64 {
		ks := chachaBlock(key, counter, nonce)
		counter++
		for j := 0; j < 64 && i+j < len(src); j++ {
			dst[i+j] = src[i+j] ^ ks[j]
		}
	}
	return dst
}

var p1305 = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))

func le(b []byte) *big.Int {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(r)
}

// poly1305 computes the one-time authenticator (RFC 8439 §2.5).
func poly1305(key, msg []byte) []byte {
	rb := append([]byte(nil), key[:16]...)
	rb[3] &= 15
	rb[7] &= 15
	rb[11] &= 15
	rb[15] &= 15
	rb[4] &= 252
	rb[8] &= 252
	rb[12] &= 252
	r, s := le(rb), le(key[16:32])
	acc := new(big.Int)
	for i := 0; i < len(msg); i += 16 {
		end := i + 16
		if end > len(msg) {
			end = len(msg)
		}
		n := le(append(append([]byte(nil), msg[i:end]...), 1))
		acc.Add(acc, n)
		acc.Mul(acc, r)
		acc.Mod(acc, p1305)
	}
	acc.Add(acc, s)
	b := acc.Bytes()
	out := make([]byte, 16)
	for i := 0; i < 16 && i < len(b); i++ {
		out[i] = b[len(b)-1-i]
	}
	return out
}

func pad16(b []byte) []byte {
	if r := len(b) % 16; r != 0 {
		b = append(b, make([]byte, 16-r)...)
	}
	return b
}

func macData(aad, ct []byte) []byte {
	m := pad16(append([]byte(nil), aad...))
	m = append(m, pad16(append([]byte(nil), ct...))...)
	m = binary.LittleEndian.AppendUint64(m, uint64(len(aad)))
	return binary.LittleEndian.AppendUint64(m, uint64(len(ct)))
}

// Seal encrypts and authenticates plaintext (ChaCha20-Poly1305, RFC 8439).
func Seal(key, nonce, plaintext, aad []byte) []byte {
	otk := chachaBlock(key, 0, nonce)
	ct := ChaCha20(key, nonce, 1, plaintext)
	return append(ct, poly1305(otk[:32], macData(aad, ct))...)
}

// ErrAuth is returned when a ChaCha20-Poly1305 tag does not verify.
var ErrAuth = errors.New("chacha20poly1305: message authentication failed")

// Open verifies and decrypts ciphertext||tag.
func Open(key, nonce, sealed, aad []byte) ([]byte, error) {
	if len(sealed) < 16 {
		return nil, ErrAuth
	}
	ct, tag := sealed[:len(sealed)-16], sealed[len(sealed)-16:]
	otk := chachaBlock(key, 0, nonce)
	if subtle.ConstantTimeCompare(tag, poly1305(otk[:32], macData(aad, ct))) != 1 {
		return nil, ErrAuth
	}
	return ChaCha20(key, nonce, 1, ct), nil
}
