// Package ovpnscan speaks just enough of OpenVPN's control channel (UDP or
// TCP 1194) to (1) tell whether the server answers an unauthenticated
// P_CONTROL_HARD_RESET_CLIENT_V2 — a server using tls-auth / tls-crypt
// drops it because the HMAC is missing — and (2) carry TLS through the
// control channel: Dialer returns net.Conns whose bytes travel in
// P_CONTROL_V1 packets (with packet IDs and ACKs), so the regular TLS
// scanner can analyse the server's TLS versions, cipher suites, groups and
// certificate chain. No VPN session is ever established.
package ovpnscan

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// Opcodes (OpenVPN ssl_pkt.h).
const (
	opControlV1        = 4
	opAckV1            = 5
	opHardResetClient2 = 7
	opHardResetServer2 = 8
)

const maxPayload = 1100

// ErrNoReset means the server did not answer the hard reset.
var ErrNoReset = errors.New("no answer to the unauthenticated OpenVPN reset (tls-auth/tls-crypt in use, not OpenVPN, or filtered)")

// packet is a decoded control-channel packet.
type packet struct {
	op        byte
	sid       []byte
	acks      []uint32
	remoteSID []byte
	pid       uint32
	payload   []byte
}

func encode(op byte, sid []byte, acks []uint32, remoteSID []byte, pid uint32, payload []byte) []byte {
	b := []byte{op << 3}
	b = append(b, sid...)
	b = append(b, byte(len(acks)))
	for _, a := range acks {
		b = binary.BigEndian.AppendUint32(b, a)
	}
	if len(acks) > 0 {
		b = append(b, remoteSID...)
	}
	if op != opAckV1 {
		b = binary.BigEndian.AppendUint32(b, pid)
	}
	return append(b, payload...)
}

func decode(b []byte) (*packet, error) {
	if len(b) < 10 {
		return nil, errors.New("short OpenVPN packet")
	}
	p := &packet{op: b[0] >> 3, sid: b[1:9]}
	n := int(b[9])
	o := 10
	if o+4*n > len(b) {
		return nil, errors.New("bad ACK array")
	}
	for i := 0; i < n; i++ {
		p.acks = append(p.acks, binary.BigEndian.Uint32(b[o:]))
		o += 4
	}
	if n > 0 {
		if o+8 > len(b) {
			return nil, errors.New("short packet")
		}
		p.remoteSID = b[o : o+8]
		o += 8
	}
	if p.op != opAckV1 {
		if o+4 > len(b) {
			return nil, errors.New("short packet")
		}
		p.pid = binary.BigEndian.Uint32(b[o:])
		o += 4
	}
	p.payload = b[o:]
	return p, nil
}

// transport frames packets for UDP (one per datagram) or TCP (2-byte length).
type transport struct {
	c   net.Conn
	tcp bool
	buf []byte
}

func (t *transport) send(b []byte) error {
	if t.tcp {
		b = append([]byte{byte(len(b) >> 8), byte(len(b))}, b...)
	}
	_, err := t.c.Write(b)
	return err
}

func (t *transport) recv() (*packet, error) {
	if t.tcp {
		var lb [2]byte
		if _, err := io.ReadFull(t.c, lb[:]); err != nil {
			return nil, err
		}
		b := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(t.c, b); err != nil {
			return nil, err
		}
		return decode(b)
	}
	if t.buf == nil {
		t.buf = make([]byte, 65535)
	}
	n, err := t.c.Read(t.buf)
	if err != nil {
		return nil, err
	}
	return decode(append([]byte(nil), t.buf[:n]...))
}

// Conn carries a byte stream (TLS) over the control channel.
type Conn struct {
	t         *transport
	sid       []byte
	remoteSID []byte
	nextPID   uint32 // ours
	expect    uint32 // next server packet ID to deliver
	pending   map[uint32][]byte
	rbuf      []byte
	mu        sync.Mutex
}

// handshake dials and performs the hard-reset exchange.
func handshake(ctx context.Context, network, addr string, timeout time.Duration, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (*Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var c net.Conn
	var err error
	if dial != nil {
		c, err = dial(dctx, network, addr)
	} else {
		var d net.Dialer
		c, err = d.DialContext(dctx, network, addr)
	}
	if err != nil {
		return nil, err
	}
	sid := make([]byte, 8)
	rand.Read(sid)
	oc := &Conn{t: &transport{c: c, tcp: network == "tcp"}, sid: sid, nextPID: 1, expect: 1, pending: map[uint32][]byte{}}
	wait := timeout
	if wait > 3*time.Second && network == "udp" {
		wait = 3 * time.Second
	}
	for attempt := 0; attempt < 2; attempt++ {
		c.SetDeadline(time.Now().Add(wait))
		if err := oc.t.send(encode(opHardResetClient2, sid, nil, nil, 0, nil)); err != nil {
			c.Close()
			return nil, err
		}
		for {
			p, err := oc.t.recv()
			if err != nil {
				break
			}
			if p.op == opHardResetServer2 {
				oc.remoteSID = append([]byte(nil), p.sid...)
				oc.ack(p.pid)
				c.SetDeadline(time.Time{})
				return oc, nil
			}
		}
		if network == "tcp" {
			break // a TCP server that ignored the reset will not answer a retry
		}
	}
	c.Close()
	return nil, ErrNoReset
}

func (c *Conn) ack(pid uint32) error {
	return c.t.send(encode(opAckV1, c.sid, []uint32{pid}, c.remoteSID, 0, nil))
}

// Write sends p in P_CONTROL_V1 packets.
func (c *Conn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := len(p)
	for len(p) > 0 {
		n := len(p)
		if n > maxPayload {
			n = maxPayload
		}
		if err := c.t.send(encode(opControlV1, c.sid, nil, nil, c.nextPID, p[:n])); err != nil {
			return total - len(p), err
		}
		c.nextPID++
		p = p[n:]
	}
	return total, nil
}

// Read returns control-channel payload bytes in packet-ID order, ACKing
// every server packet.
func (c *Conn) Read(p []byte) (int, error) {
	for len(c.rbuf) == 0 {
		if b, ok := c.pending[c.expect]; ok {
			delete(c.pending, c.expect)
			c.expect++
			c.rbuf = b
			break
		}
		pk, err := c.t.recv()
		if err != nil {
			return 0, err
		}
		if pk.op != opControlV1 {
			continue
		}
		c.mu.Lock()
		c.ack(pk.pid)
		c.mu.Unlock()
		if pk.pid >= c.expect {
			if _, dup := c.pending[pk.pid]; !dup {
				c.pending[pk.pid] = pk.payload
			}
		}
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

func (c *Conn) Close() error                       { return c.t.c.Close() }
func (c *Conn) LocalAddr() net.Addr                { return c.t.c.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.t.c.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.t.c.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.t.c.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.t.c.SetWriteDeadline(t) }

// Probe reports whether host:port answers an unauthenticated reset.
func Probe(ctx context.Context, host string, port int, network string, timeout time.Duration, dial func(ctx context.Context, network, addr string) (net.Conn, error)) error {
	c, err := handshake(ctx, network, net.JoinHostPort(host, strconv.Itoa(port)), timeout, dial)
	if err != nil {
		return err
	}
	return c.Close()
}

// Dialer returns a dial function for the TLS scanner: every call opens a
// fresh control-channel session to host:port over network ("udp"/"tcp").
func Dialer(host string, port int, network string, timeout time.Duration, dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, _, _ string) (net.Conn, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return handshake(ctx, network, addr, timeout, dial)
	}
}
