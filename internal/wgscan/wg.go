// Package wgscan checks a WireGuard endpoint (UDP 51820).
//
// WireGuard answers nothing to a sender that is not a configured peer, so
// without credentials only "closed" (ICMP port unreachable) versus "open or
// filtered" can be told apart. Given a client configuration (wg-quick
// format: the interface private key, the server's public key and an
// optional preshared key) the scanner performs a real
// Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s handshake initiation and verifies
// the response, proving that the server holds the expected static key and
// the same PSK. No data packets are ever sent.
package wgscan

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rom/qcertchecker/internal/model"
	"github.com/rom/qcertchecker/internal/xcrypto"
)

const (
	construction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	identifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	labelMAC1    = "mac1----"
)

// Config is the part of a wg-quick configuration the handshake needs.
type Config struct {
	PrivateKey   []byte // client static private key
	PeerKey      []byte // server static public key
	PresharedKey []byte // optional
	Endpoint     string // optional host:port from [Peer]
}

// ParseConfig reads a wg-quick / wg(8) configuration. When it lists several
// peers, the first one is used.
func ParseConfig(text string) (*Config, error) {
	c := &Config{}
	section := ""
	peers := 0
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			if section == "peer" {
				peers++
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		key := func() ([]byte, error) {
			b, err := base64.StdEncoding.DecodeString(v)
			if err != nil || len(b) != 32 {
				return nil, fmt.Errorf("%s: not a base64 32-byte key", k)
			}
			return b, nil
		}
		var err error
		switch {
		case section == "interface" && k == "privatekey":
			c.PrivateKey, err = key()
		case section == "peer" && peers == 1 && k == "publickey":
			c.PeerKey, err = key()
		case section == "peer" && peers == 1 && k == "presharedkey":
			c.PresharedKey, err = key()
		case section == "peer" && peers == 1 && k == "endpoint":
			c.Endpoint = v
		}
		if err != nil {
			return nil, err
		}
	}
	if c.PrivateKey == nil || c.PeerKey == nil {
		return nil, errors.New("WireGuard config needs [Interface] PrivateKey and [Peer] PublicKey")
	}
	return c, nil
}

// Options configure a scan.
type Options struct {
	Timeout time.Duration
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	Config  *Config
	Now     func() time.Time
}

func kdf(c, input []byte, n int) [][]byte {
	t0 := xcrypto.HMAC(c, input)
	var out [][]byte
	prev := []byte{}
	for i := 1; i <= n; i++ {
		prev = xcrypto.HMAC(t0, prev, []byte{byte(i)})
		out = append(out, prev)
	}
	return out
}

func nonce(counter uint64) []byte {
	n := make([]byte, 12)
	binary.LittleEndian.PutUint64(n[4:], counter)
	return n
}

func tai64n(t time.Time) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b, 0x400000000000000a+uint64(t.Unix()))
	binary.BigEndian.PutUint32(b[8:], uint32(t.Nanosecond()))
	return b
}

// handshakeState keeps what is needed to verify the response.
type handshakeState struct {
	c, h      []byte
	ePriv     *ecdh.PrivateKey
	sPriv     *ecdh.PrivateKey
	psk       []byte
	senderIdx uint32
}

// initiation builds message type 1 (148 bytes).
func initiation(cfg *Config, now time.Time) ([]byte, *handshakeState, error) {
	curve := ecdh.X25519()
	sPriv, err := curve.NewPrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, nil, err
	}
	rPub, err := curve.NewPublicKey(cfg.PeerKey)
	if err != nil {
		return nil, nil, err
	}
	ePriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	c := xcrypto.Hash([]byte(construction))
	h := xcrypto.Hash(c, []byte(identifier))
	h = xcrypto.Hash(h, cfg.PeerKey)
	ePub := ePriv.PublicKey().Bytes()
	c = kdf(c, ePub, 1)[0]
	h = xcrypto.Hash(h, ePub)
	dh, err := ePriv.ECDH(rPub)
	if err != nil {
		return nil, nil, err
	}
	ck := kdf(c, dh, 2)
	c = ck[0]
	static := xcrypto.Seal(ck[1], nonce(0), sPriv.PublicKey().Bytes(), h)
	h = xcrypto.Hash(h, static)
	dh, err = sPriv.ECDH(rPub)
	if err != nil {
		return nil, nil, err
	}
	ck = kdf(c, dh, 2)
	c = ck[0]
	ts := xcrypto.Seal(ck[1], nonce(0), tai64n(now), h)
	h = xcrypto.Hash(h, ts)

	var idx [4]byte
	rand.Read(idx[:])
	msg := []byte{1, 0, 0, 0}
	msg = append(msg, idx[:]...)
	msg = append(msg, ePub...)
	msg = append(msg, static...)
	msg = append(msg, ts...)
	mac1 := xcrypto.BLAKE2s(16, xcrypto.Hash([]byte(labelMAC1), cfg.PeerKey), msg)
	msg = append(msg, mac1...)
	msg = append(msg, make([]byte, 16)...) // mac2: no cookie
	psk := cfg.PresharedKey
	if psk == nil {
		psk = make([]byte, 32)
	}
	return msg, &handshakeState{c: c, h: h, ePriv: ePriv, sPriv: sPriv, psk: psk, senderIdx: binary.LittleEndian.Uint32(idx[:])}, nil
}

// verifyResponse checks message type 2 (92 bytes).
func (st *handshakeState) verifyResponse(b []byte) error {
	if len(b) != 92 || b[0] != 2 {
		return errors.New("not a handshake response")
	}
	if binary.LittleEndian.Uint32(b[8:]) != st.senderIdx {
		return errors.New("response for another session")
	}
	ePubR := b[12:44]
	curve := ecdh.X25519()
	er, err := curve.NewPublicKey(ePubR)
	if err != nil {
		return err
	}
	c := kdf(st.c, ePubR, 1)[0]
	h := xcrypto.Hash(st.h, ePubR)
	dh, err := st.ePriv.ECDH(er)
	if err != nil {
		return err
	}
	c = kdf(c, dh, 1)[0]
	dh, err = st.sPriv.ECDH(er)
	if err != nil {
		return err
	}
	c = kdf(c, dh, 1)[0]
	k := kdf(c, st.psk, 3)
	h = xcrypto.Hash(h, k[1])
	if _, err := xcrypto.Open(k[2], nonce(0), b[44:60], h); err != nil {
		return errors.New("handshake response does not authenticate (wrong server key or preshared key)")
	}
	return nil
}

func dialUDP(ctx context.Context, addr string, o Options) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	if o.Dial != nil {
		return o.Dial(dctx, "udp", addr)
	}
	var d net.Dialer
	return d.DialContext(dctx, "udp", addr)
}

func refused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || (err != nil && strings.Contains(err.Error(), "connection refused"))
}

// Scan probes host:port.
func Scan(ctx context.Context, host string, port int, o Options) (*model.WireGuardResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	res := &model.WireGuardResult{}
	wait := o.Timeout
	if wait > 3*time.Second {
		wait = 3 * time.Second
	}
	if o.Config != nil {
		res.Authenticated = true
		res.PSK = o.Config.PresharedKey != nil
		res.PeerKey = base64.StdEncoding.EncodeToString(o.Config.PeerKey)
	}
	for attempt := 0; attempt < 2; attempt++ {
		var msg []byte
		var st *handshakeState
		var err error
		if o.Config != nil {
			msg, st, err = initiation(o.Config, now())
			if err != nil {
				return nil, err
			}
		} else {
			// A syntactically valid initiation from an unknown key: the
			// server drops it, but a closed port answers ICMP unreachable.
			msg = make([]byte, 148)
			msg[0] = 1
			rand.Read(msg[4:])
		}
		c, err := dialUDP(ctx, addr, o)
		if err != nil {
			return nil, err
		}
		c.SetDeadline(time.Now().Add(wait))
		if _, err := c.Write(msg); err != nil {
			c.Close()
			if refused(err) {
				res.State = "closed"
				return res, nil
			}
			return nil, err
		}
		buf := make([]byte, 2048)
		for {
			n, err := c.Read(buf)
			if err != nil {
				c.Close()
				if refused(err) {
					res.State = "closed"
					return res, nil
				}
				break
			}
			switch {
			case n == 64 && buf[0] == 3:
				res.CookieReply = true
			case n == 92 && buf[0] == 2 && st != nil:
				if err := st.verifyResponse(buf[:n]); err != nil {
					res.State, res.Error = "bad response", err.Error()
				} else {
					res.State, res.HandshakeOK = "handshake ok", true
				}
				c.Close()
				return res, nil
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	res.State = "open|filtered"
	if o.Config != nil {
		res.State = "no response"
	}
	return res, nil
}
