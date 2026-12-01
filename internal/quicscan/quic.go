// Package quicscan checks QUIC endpoints (HTTP/3 on UDP 443, DNS over QUIC
// on UDP 853, ...). It sends a Version Negotiation probe to list the QUIC
// versions the server supports, then runs real QUIC v1 handshakes (RFC 9000
// / 9001) up to the server's Finished, using crypto/tls's QUICConn for the
// TLS 1.3 part: one with the default key-exchange groups and ALPNs, and
// one per group to find out which key exchanges (including the ML-KEM
// hybrid) the server accepts. No stream is ever opened.
package quicscan

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Options configure a scan.
type Options struct {
	Timeout time.Duration
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	SNI     string
	ALPN    []string
}

// DefaultALPN is offered when Options.ALPN is empty.
var DefaultALPN = []string{"h3", "h3-29", "doq", "hq-interop"}

const datagramSize = 1200

func dial(ctx context.Context, addr string, o Options) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	if o.Dial != nil {
		return o.Dial(dctx, "udp", addr)
	}
	var d net.Dialer
	return d.DialContext(dctx, "udp", addr)
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// VersionName names a QUIC version number.
func VersionName(v uint32) string {
	switch {
	case v == 1:
		return "QUIC v1 (RFC 9000)"
	case v == 0x6b3343cf:
		return "QUIC v2 (RFC 9369)"
	case v == 0x709a50c4:
		return "QUIC v2 draft"
	case v&0xffffff00 == 0xff000000:
		return "draft-" + strconv.Itoa(int(v&0xff))
	case v&0x0f0f0f0f == 0x0a0a0a0a:
		return fmt.Sprintf("reserved 0x%08x (greasing)", v)
	case v&0xffffff00 == 0x51303400 || v&0xffffff00 == 0x51303500: // Q04x / Q05x
		return "Google QUIC " + string([]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	case v>>8 == 0x543130: // T05x
		return "Google QUIC " + string([]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	}
	return fmt.Sprintf("0x%08x", v)
}

// VersionNegotiation sends a packet with a reserved version and returns
// the versions listed in the server's Version Negotiation packet.
func VersionNegotiation(ctx context.Context, addr string, o Options) ([]uint32, error) {
	c, err := dial(ctx, addr, o)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dcid, scid := randBytes(8), randBytes(8)
	pkt := []byte{0xc0 | randBytes(1)[0]&0x3f}
	pkt = binary.BigEndian.AppendUint32(pkt, 0x1a2a3a4a)
	pkt = append(pkt, 8)
	pkt = append(pkt, dcid...)
	pkt = append(pkt, 8)
	pkt = append(pkt, scid...)
	pkt = append(pkt, make([]byte, datagramSize-len(pkt))...)
	wait := o.Timeout
	if wait > 2*time.Second {
		wait = 2 * time.Second
	}
	buf := make([]byte, 65535)
	for attempt := 0; attempt < 2; attempt++ {
		c.SetDeadline(time.Now().Add(wait))
		if _, err := c.Write(pkt); err != nil {
			return nil, err
		}
		n, err := c.Read(buf)
		if err != nil {
			if isRefused(err) {
				return nil, err
			}
			continue
		}
		h, _, err := parseLong(buf[:n])
		if err == nil && h.version == 0 {
			return h.versions, nil
		}
	}
	return nil, errors.New("no Version Negotiation response")
}

func isRefused(err error) bool {
	return err != nil && strings.Contains(err.Error(), "connection refused")
}

// HandshakeResult is the outcome of one handshake.
type HandshakeResult struct {
	State          tls.ConnectionState
	Retry          bool
	PeerTransport  []byte
	DatagramsSent  int
	DatagramsRecvd int
}

// space is one packet-number space / encryption level.
type space struct {
	rkeys, wkeys *keys
	nextPN       uint64
	recvd        map[uint64]bool
	ackPending   bool
	// CRYPTO stream
	out      []byte // all bytes TLS wrote at this level
	sentUpTo int
	inOff    uint64
	inPend   map[uint64][]byte
}

type conn struct {
	c           net.Conn
	tls         *tls.QUICConn
	dcid, scid  []byte
	origDCID    []byte
	token       []byte
	spaces      [2]*space // Initial, Handshake
	retried     bool
	gotServer   bool
	done        bool
	peerTP      []byte
	sent, recvd int
}

func levelIndex(l tls.QUICEncryptionLevel) int {
	switch l {
	case tls.QUICEncryptionLevelInitial:
		return 0
	case tls.QUICEncryptionLevelHandshake:
		return 1
	}
	return -1
}

func transportParams(scid []byte) []byte {
	var b []byte
	p := func(id uint64, v []byte) {
		b = appendVarint(b, id)
		b = appendVarint(b, uint64(len(v)))
		b = append(b, v...)
	}
	vi := func(x uint64) []byte { return appendVarint(nil, x) }
	p(0x01, vi(10000)) // max_idle_timeout (ms)
	p(0x04, vi(1<<20)) // initial_max_data
	p(0x05, vi(1<<18)) // initial_max_stream_data_bidi_local
	p(0x06, vi(1<<18)) // initial_max_stream_data_bidi_remote
	p(0x07, vi(1<<18)) // initial_max_stream_data_uni
	p(0x08, vi(100))   // initial_max_streams_bidi
	p(0x09, vi(100))   // initial_max_streams_uni
	p(0x0f, scid)      // initial_source_connection_id
	return b
}

// drain processes TLS events.
func (q *conn) drain() error {
	for {
		e := q.tls.NextEvent()
		switch e.Kind {
		case tls.QUICNoEvent:
			return nil
		case tls.QUICSetReadSecret, tls.QUICSetWriteSecret:
			i := levelIndex(e.Level)
			if i < 0 {
				continue // 1-RTT keys: not needed
			}
			k, err := newKeys(e.Suite, append([]byte(nil), e.Data...))
			if err != nil {
				return err
			}
			if e.Kind == tls.QUICSetReadSecret {
				q.spaces[i].rkeys = k
			} else {
				q.spaces[i].wkeys = k
			}
		case tls.QUICWriteData:
			if i := levelIndex(e.Level); i >= 0 {
				q.spaces[i].out = append(q.spaces[i].out, e.Data...)
			}
		case tls.QUICTransportParameters:
			q.peerTP = append([]byte(nil), e.Data...)
		case tls.QUICTransportParametersRequired:
			q.tls.SetTransportParameters(transportParams(q.scid))
		case tls.QUICHandshakeDone:
			q.done = true
		}
	}
}

func ackFrame(s *space) []byte {
	if len(s.recvd) == 0 {
		return nil
	}
	var pns []uint64
	for pn := range s.recvd {
		pns = append(pns, pn)
	}
	sort.Slice(pns, func(i, j int) bool { return pns[i] > pns[j] })
	first := uint64(0)
	for i := 1; i < len(pns) && pns[i] == pns[i-1]-1; i++ {
		first++
	}
	b := appendVarint([]byte{0x02}, pns[0])
	b = appendVarint(b, 0) // ack delay
	b = appendVarint(b, 0) // no extra ranges
	return appendVarint(b, first)
}

// flush sends pending CRYPTO data and ACKs. Datagrams that carry an
// Initial packet are padded to 1200 bytes, as clients must.
func (q *conn) flush(closing bool) error {
	const chunk = 1000
	for {
		var dgram []byte
		hasInitial := false
		for i, s := range q.spaces {
			if s.wkeys == nil {
				continue
			}
			var payload []byte
			if s.ackPending {
				payload = append(payload, ackFrame(s)...)
				s.ackPending = false
			}
			if s.sentUpTo < len(s.out) && len(dgram) < 400 {
				end := s.sentUpTo + chunk
				if end > len(s.out) {
					end = len(s.out)
				}
				f := appendVarint([]byte{0x06}, uint64(s.sentUpTo))
				f = appendVarint(f, uint64(end-s.sentUpTo))
				payload = append(append(payload, f...), s.out[s.sentUpTo:end]...)
				s.sentUpTo = end
			}
			if closing && i == 1 {
				payload = append(payload, 0x1c, 0x00, 0x00, 0x00) // CONNECTION_CLOSE, NO_ERROR
			}
			if len(payload) == 0 {
				continue
			}
			typ := byte(typeInitial)
			var token []byte
			if i == 1 {
				typ = typeHandshake
			} else {
				hasInitial = true
				token = q.token
				// Pad the Initial so the whole datagram reaches 1200 bytes.
				overhead := 1 + 4 + 1 + len(q.dcid) + 1 + len(q.scid) + len(appendVarint(nil, uint64(len(token)))) + len(token) + 2 + 2 + 16
				if want := datagramSize - len(dgram) - overhead - len(payload); want > 0 {
					payload = append(payload, make([]byte, want)...)
				}
			}
			dgram = append(dgram, sealLong(typ, s.wkeys, 1, q.dcid, q.scid, token, s.nextPN, payload)...)
			s.nextPN++
		}
		if len(dgram) == 0 {
			return nil
		}
		_ = hasInitial
		if _, err := q.c.Write(dgram); err != nil {
			return err
		}
		q.sent++
		more := false
		for _, s := range q.spaces {
			if s.wkeys != nil && s.sentUpTo < len(s.out) {
				more = true
			}
		}
		if !more {
			return nil
		}
	}
}

// errClosed carries a server CONNECTION_CLOSE.
type errClosed struct {
	code   uint64
	reason string
}

func (e errClosed) Error() string {
	if e.code >= 0x100 && e.code <= 0x1ff {
		return fmt.Sprintf("server closed the connection: TLS alert %d (%s) %s", e.code-0x100, alertName(byte(e.code-0x100)), e.reason)
	}
	return fmt.Sprintf("server closed the connection: error 0x%x %s", e.code, e.reason)
}

func alertName(a byte) string {
	switch a {
	case 40:
		return "handshake_failure"
	case 47:
		return "illegal_parameter"
	case 70:
		return "protocol_version"
	case 80:
		return "internal_error"
	case 109:
		return "missing_extension"
	case 112:
		return "unrecognized_name"
	case 120:
		return "no_application_protocol"
	}
	return "alert"
}

// frames processes the frames of a decrypted packet at level i.
func (q *conn) frames(i int, p []byte) error {
	s := q.spaces[i]
	for len(p) > 0 {
		t, n, err := readVarint(p)
		if err != nil {
			return err
		}
		p = p[n:]
		rd := func() uint64 {
			v, n, e := readVarint(p)
			if e != nil {
				err = e
				return 0
			}
			p = p[n:]
			return v
		}
		switch t {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK
			rd()
			rd()
			cnt := rd()
			rd()
			for j := uint64(0); j < cnt && err == nil; j++ {
				rd()
				rd()
			}
			if t == 0x03 {
				rd()
				rd()
				rd()
			}
		case 0x06: // CRYPTO
			off, ln := rd(), rd()
			if err != nil || uint64(len(p)) < ln {
				return errShort
			}
			data := p[:ln]
			p = p[ln:]
			if off+ln <= s.inOff {
				continue
			}
			if off < s.inOff {
				data = data[s.inOff-off:]
				off = s.inOff
			}
			s.inPend[off] = append([]byte(nil), data...)
			for {
				d, ok := s.inPend[s.inOff]
				if !ok {
					break
				}
				delete(s.inPend, s.inOff)
				lvl := tls.QUICEncryptionLevelInitial
				if i == 1 {
					lvl = tls.QUICEncryptionLevelHandshake
				}
				if err := q.tls.HandleData(lvl, d); err != nil {
					return err
				}
				s.inOff += uint64(len(d))
				if err := q.drain(); err != nil {
					return err
				}
			}
		case 0x07: // NEW_TOKEN
			ln := rd()
			if uint64(len(p)) < ln {
				return errShort
			}
			p = p[ln:]
		case 0x1c, 0x1d: // CONNECTION_CLOSE
			code := rd()
			if t == 0x1c {
				rd()
			}
			ln := rd()
			if uint64(len(p)) < ln {
				ln = uint64(len(p))
			}
			return errClosed{code, string(p[:ln])}
		default:
			return nil // frames not allowed at this level; ignore the rest
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// datagram processes one received UDP datagram.
func (q *conn) datagram(d []byte) error {
	for len(d) > 0 {
		if d[0]&0x80 == 0 {
			return nil // short header (1-RTT): not needed
		}
		h, rest, err := parseLong(d)
		if err != nil {
			return nil
		}
		d = rest
		if h.version == 0 {
			return fmt.Errorf("server does not support QUIC v1 (offers %s)", versionList(h.versions))
		}
		if h.typ == typeRetry {
			if q.retried || q.gotServer {
				return nil
			}
			q.retried = true
			q.token = append([]byte(nil), h.token...)
			q.dcid = append([]byte(nil), h.scid...)
			c, s := initialKeys(q.dcid)
			q.spaces[0].wkeys, q.spaces[0].rkeys = c, s
			q.spaces[0].sentUpTo = 0
			return q.flush(false)
		}
		var i int
		switch h.typ {
		case typeInitial:
			i = 0
		case typeHandshake:
			i = 1
		default:
			continue
		}
		s := q.spaces[i]
		if s.rkeys == nil {
			continue
		}
		pn, pt, err := h.open(s.rkeys)
		if err != nil {
			continue
		}
		if !q.gotServer {
			q.gotServer = true
			q.dcid = append([]byte(nil), h.scid...)
		}
		if !s.recvd[pn] {
			s.recvd[pn] = true
			s.ackPending = true
		}
		if err := q.frames(i, pt); err != nil {
			return err
		}
	}
	return nil
}

func versionList(v []uint32) string {
	var s []string
	for _, x := range v {
		s = append(s, VersionName(x))
	}
	return strings.Join(s, ", ")
}

// Handshake runs one QUIC v1 handshake with the given TLS configuration.
func Handshake(ctx context.Context, addr string, o Options, cfg *tls.Config) (*HandshakeResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	c, err := dial(ctx, addr, o)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	q := &conn{c: c, dcid: randBytes(8), scid: randBytes(8)}
	q.origDCID = q.dcid
	for i := range q.spaces {
		q.spaces[i] = &space{recvd: map[uint64]bool{}, inPend: map[uint64][]byte{}}
	}
	q.spaces[0].wkeys, q.spaces[0].rkeys = initialKeys(q.dcid)
	q.tls = tls.QUICClient(&tls.QUICConfig{TLSConfig: cfg})
	q.tls.SetTransportParameters(transportParams(q.scid))
	defer q.tls.Close()
	if err := q.tls.Start(ctx); err != nil {
		return nil, err
	}
	if err := q.drain(); err != nil {
		return nil, err
	}
	if err := q.flush(false); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(o.Timeout)
	buf := make([]byte, 65535)
	pto := 600 * time.Millisecond
	for !q.done {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if time.Now().After(deadline) {
			if !q.gotServer {
				return nil, errors.New("no QUIC response")
			}
			return nil, errors.New("QUIC handshake timed out")
		}
		c.SetReadDeadline(time.Now().Add(pto))
		n, err := c.Read(buf)
		if err != nil {
			if isRefused(err) {
				return nil, err
			}
			// Probe timeout: retransmit outstanding CRYPTO data, or send
			// ACKs (which also raise the server's anti-amplification limit).
			for _, s := range q.spaces {
				if s.wkeys != nil && (!q.gotServer || s == q.spaces[1]) {
					s.sentUpTo = 0
				}
				s.ackPending = s.ackPending || len(s.recvd) > 0
			}
			if err := q.flush(false); err != nil {
				return nil, err
			}
			pto *= 2
			continue
		}
		q.recvd++
		if err := q.datagram(buf[:n]); err != nil {
			return nil, err
		}
		if err := q.flush(q.done); err != nil {
			return nil, err
		}
	}
	return &HandshakeResult{State: q.tls.ConnectionState(), Retry: q.retried, PeerTransport: q.peerTP,
		DatagramsSent: q.sent, DatagramsRecvd: q.recvd}, nil
}

// TransportParameters decodes the interesting server transport parameters.
func TransportParameters(b []byte) map[string]string {
	names := map[uint64]string{0x01: "max_idle_timeout", 0x03: "max_udp_payload_size", 0x04: "initial_max_data",
		0x08: "initial_max_streams_bidi", 0x09: "initial_max_streams_uni", 0x0b: "max_ack_delay",
		0x0c: "disable_active_migration", 0x0d: "preferred_address", 0x0e: "active_connection_id_limit",
		0x10: "retry_source_connection_id", 0x11: "version_information", 0x20: "max_datagram_frame_size",
		0x2ab2: "grease_quic_bit"}
	out := map[string]string{}
	for len(b) > 0 {
		id, n, err := readVarint(b)
		if err != nil {
			break
		}
		b = b[n:]
		ln, n, err := readVarint(b)
		if err != nil || uint64(len(b)-n) < ln {
			break
		}
		v := b[n : n+int(ln)]
		b = b[n+int(ln):]
		name, ok := names[id]
		if !ok {
			continue
		}
		switch id {
		case 0x0c, 0x2ab2:
			out[name] = "yes"
		case 0x0d, 0x10:
			out[name] = "present"
		case 0x11:
			var vs []string
			for i := 4; i+4 <= len(v); i += 4 {
				vs = append(vs, VersionName(binary.BigEndian.Uint32(v[i:])))
			}
			if len(v) >= 4 {
				out[name] = "chosen " + VersionName(binary.BigEndian.Uint32(v)) + "; available " + strings.Join(vs, ", ")
			}
		default:
			x, _, err := readVarint(v)
			if err == nil {
				out[name] = strconv.FormatUint(x, 10)
				if id == 0x01 || id == 0x0b {
					out[name] += " ms"
				}
			}
		}
	}
	return out
}
