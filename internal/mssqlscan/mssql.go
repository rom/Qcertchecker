// Package mssqlscan checks Microsoft SQL Server's TDS transport (TCP 1433).
// A PRELOGIN exchange (MS-TDS §2.2.6.5) reveals the server version and its
// encryption setting. With TDS 7.x the TLS handshake travels inside TDS
// PRELOGIN packets, so Dialer returns net.Conns that wrap and unwrap them,
// letting the regular TLS scanner analyse the server's TLS. TDS 8.0
// ("strict" encryption, SQL Server 2022+) starts with TLS directly, with
// ALPN "tds/8.0". No login is ever sent.
package mssqlscan

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// Packet types and PRELOGIN option tokens.
const (
	pktPrelogin = 0x12
	pktReply    = 0x04

	optVersion    = 0
	optEncryption = 1
	optInstance   = 2
	optThreadID   = 3
	optMARS       = 4
	optTerminator = 0xff

	EncryptOff    = 0
	EncryptOn     = 1
	EncryptNotSup = 2
	EncryptReq    = 3
)

// ALPN8 is the TDS 8.0 application protocol.
const ALPN8 = "tds/8.0"

// EncryptionName names a PRELOGIN ENCRYPTION value.
func EncryptionName(v byte) string {
	switch v {
	case EncryptOff:
		return "login only (ENCRYPT_OFF)"
	case EncryptOn:
		return "on (ENCRYPT_ON)"
	case EncryptNotSup:
		return "not supported (ENCRYPT_NOT_SUP)"
	case EncryptReq:
		return "required (ENCRYPT_REQ)"
	}
	return "value " + strconv.Itoa(int(v))
}

// Options configure a scan.
type Options struct {
	Timeout time.Duration
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	SNI     string
}

func packet(typ byte, id byte, payload []byte) []byte {
	b := []byte{typ, 0x01, 0, 0, 0, 0, id, 0}
	binary.BigEndian.PutUint16(b[2:], uint16(8+len(payload)))
	return append(b, payload...)
}

// prelogin builds a PRELOGIN payload asking for the given encryption.
func prelogin(encrypt byte) []byte {
	type opt struct {
		tok  byte
		data []byte
	}
	opts := []opt{
		{optVersion, []byte{0, 0, 0, 0, 0, 0}},
		{optEncryption, []byte{encrypt}},
		{optInstance, []byte{0}},
		{optThreadID, []byte{0, 0, 0, 0}},
		{optMARS, []byte{0}},
	}
	off := len(opts)*5 + 1
	var hdr, data []byte
	for _, o := range opts {
		hdr = append(hdr, o.tok)
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(off+len(data)))
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(o.data)))
		data = append(data, o.data...)
	}
	return append(append(hdr, optTerminator), data...)
}

// parsePrelogin decodes the option list of a PRELOGIN response.
func parsePrelogin(p []byte) (map[byte][]byte, error) {
	out := map[byte][]byte{}
	for i := 0; ; i += 5 {
		if i >= len(p) {
			return nil, errors.New("truncated PRELOGIN response")
		}
		if p[i] == optTerminator {
			return out, nil
		}
		if i+5 > len(p) {
			return nil, errors.New("truncated PRELOGIN option")
		}
		off, l := int(binary.BigEndian.Uint16(p[i+1:])), int(binary.BigEndian.Uint16(p[i+3:]))
		if off+l > len(p) {
			return nil, errors.New("PRELOGIN option out of range")
		}
		out[p[i]] = p[off : off+l]
	}
}

// readPacket reads one TDS packet (header + payload).
func readPacket(r io.Reader) (byte, byte, []byte, error) {
	var h [8]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(h[2:]))
	if n < 8 {
		return 0, 0, nil, errors.New("bad TDS packet length")
	}
	p := make([]byte, n-8)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, 0, nil, err
	}
	return h[0], h[1], p, nil
}

// readMessage reads TDS packets until end-of-message.
func readMessage(r io.Reader) (byte, []byte, error) {
	var msg []byte
	for {
		typ, status, p, err := readPacket(r)
		if err != nil {
			return 0, nil, err
		}
		msg = append(msg, p...)
		if status&0x01 != 0 {
			return typ, msg, nil
		}
		if len(msg) > 1<<20 {
			return 0, nil, errors.New("TDS message too large")
		}
	}
}

func dial(ctx context.Context, addr string, o Options) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	if o.Dial != nil {
		return o.Dial(dctx, "tcp", addr)
	}
	var d net.Dialer
	return d.DialContext(dctx, "tcp", addr)
}

// exchange sends PRELOGIN and returns the server's options.
func exchange(c net.Conn, encrypt byte, timeout time.Duration) (map[byte][]byte, error) {
	c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(packet(pktPrelogin, 1, prelogin(encrypt))); err != nil {
		return nil, err
	}
	typ, msg, err := readMessage(c)
	if err != nil {
		return nil, fmt.Errorf("no PRELOGIN response: %w", err)
	}
	if typ != pktReply {
		return nil, fmt.Errorf("unexpected TDS packet type 0x%02x", typ)
	}
	c.SetDeadline(time.Time{})
	return parsePrelogin(msg)
}

// Product names a SQL Server major/minor version.
func Product(major, minor int) string {
	switch major {
	case 8:
		return "SQL Server 2000"
	case 9:
		return "SQL Server 2005"
	case 10:
		if minor >= 50 {
			return "SQL Server 2008 R2"
		}
		return "SQL Server 2008"
	case 11:
		return "SQL Server 2012"
	case 12:
		return "SQL Server 2014"
	case 13:
		return "SQL Server 2016"
	case 14:
		return "SQL Server 2017"
	case 15:
		return "SQL Server 2019"
	case 16:
		return "SQL Server 2022"
	case 17:
		return "SQL Server 2025"
	}
	return ""
}

// tdsConn carries TLS records in TDS PRELOGIN packets.
type tdsConn struct {
	net.Conn
	rbuf []byte
	id   byte
	mu   sync.Mutex
}

func (c *tdsConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := len(p)
	for len(p) > 0 {
		n := len(p)
		if n > 4088 {
			n = 4088
		}
		c.id++
		if _, err := c.Conn.Write(packet(pktPrelogin, c.id, p[:n])); err != nil {
			return total - len(p), err
		}
		p = p[n:]
	}
	return total, nil
}

func (c *tdsConn) Read(p []byte) (int, error) {
	for len(c.rbuf) == 0 {
		_, _, payload, err := readPacket(c.Conn)
		if err != nil {
			return 0, err
		}
		c.rbuf = payload
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

// Dialer returns a dial function for the TLS scanner: each call connects,
// negotiates encryption in PRELOGIN, and returns a conn that wraps TLS
// records in TDS packets.
func Dialer(host string, port int, o Options) func(ctx context.Context, _, _ string) (net.Conn, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, err := dial(ctx, addr, o)
		if err != nil {
			return nil, err
		}
		opts, err := exchange(c, EncryptOn, o.Timeout)
		if err != nil {
			c.Close()
			return nil, err
		}
		if e := opts[optEncryption]; len(e) == 1 && e[0] == EncryptNotSup {
			c.Close()
			return nil, errors.New("SQL Server does not support encryption")
		}
		return &tdsConn{Conn: c}, nil
	}
}

// Scan reads the PRELOGIN response and probes TDS 8.0.
func Scan(ctx context.Context, host string, port int, o Options) (*model.MSSQLResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	res := &model.MSSQLResult{}
	res.TDS8 = probeTDS8(ctx, addr, o)

	c, err := dial(ctx, addr, o)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	opts, err := exchange(c, EncryptOff, o.Timeout)
	if err != nil {
		if res.TDS8 {
			res.StrictOnly = true // TLS first, no clear-text PRELOGIN
			return res, nil
		}
		return nil, err
	}
	if v := opts[optVersion]; len(v) >= 4 {
		major, minor, build := int(v[0]), int(v[1]), int(binary.BigEndian.Uint16(v[2:]))
		res.Version = fmt.Sprintf("%d.%d.%d", major, minor, build)
		res.Product = Product(major, minor)
		res.Major = major
	}
	if e := opts[optEncryption]; len(e) == 1 {
		res.Encryption = EncryptionName(e[0])
		res.EncryptionCode = int(e[0])
	}
	if m := opts[optMARS]; len(m) == 1 {
		res.MARS = m[0] == 1
	}
	return res, nil
}

func probeTDS8(ctx context.Context, addr string, o Options) bool {
	c, err := dial(ctx, addr, o)
	if err != nil {
		return false
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{ServerName: o.SNI, InsecureSkipVerify: true, NextProtos: []string{ALPN8}, MinVersion: tls.VersionTLS12})
	tc.SetDeadline(time.Now().Add(o.Timeout))
	if err := tc.HandshakeContext(ctx); err != nil {
		return false
	}
	return tc.ConnectionState().NegotiatedProtocol == ALPN8
}
