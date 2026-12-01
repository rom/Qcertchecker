package quicscan

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type serverOpts struct {
	alpn   []string
	curves []tls.CurveID
	retry  bool
	noV1   bool
}

// testChain makes root → intermediate → leaf with 4096-bit RSA keys, so
// the server's flight exceeds the 3× anti-amplification budget of a single
// client Initial.
func testChain(t *testing.T) tls.Certificate {
	key := func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rk, ik, lk := key(), key(), key()
	now := time.Now()
	mk := func(serial int64, cn string, ca bool, pub *rsa.PublicKey, parent *x509.Certificate, pk *rsa.PrivateKey) *x509.Certificate {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour), IsCA: ca, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, DNSNames: []string{"quic.test"}}
		if parent == nil {
			parent = tpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, pk)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	root := mk(1, "Test Root", true, &rk.PublicKey, nil, rk)
	inter := mk(2, "Test Intermediate", true, &ik.PublicKey, root, rk)
	leaf := mk(3, "quic.test", false, &lk.PublicKey, inter, ik)
	return tls.Certificate{Certificate: [][]byte{leaf.Raw, inter.Raw}, PrivateKey: lk}
}

// fakeQUIC is a QUIC v1 server built from this package's packet layer and
// crypto/tls's QUICConn: it validates that the client's packets decrypt,
// enforces the 3× anti-amplification limit until it receives a Handshake
// packet, and can require a Retry.
func fakeQUIC(t *testing.T, cert tls.Certificate, so serverOpts) int {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	type sess struct {
		tls        *tls.QUICConn
		scid, dcid []byte
		sp         [2]*space
		budget     int // bytes the server may still send (anti-amplification)
		validated  bool
		queue      [][]byte
		mu         sync.Mutex
	}
	sessions := map[string]*sess{}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: so.alpn, CurvePreferences: so.curves, MinVersion: tls.VersionTLS13}
	send := func(s *sess, addr net.Addr, d []byte) {
		if !s.validated && len(d) > s.budget {
			s.queue = append(s.queue, d)
			return
		}
		s.budget -= len(d)
		pc.WriteTo(d, addr)
	}
	flushQueue := func(s *sess, addr net.Addr) {
		q := s.queue
		s.queue = nil
		for _, d := range q {
			send(s, addr, d)
		}
	}
	drain := func(s *sess) {
		for {
			e := s.tls.NextEvent()
			switch e.Kind {
			case tls.QUICNoEvent:
				return
			case tls.QUICSetReadSecret, tls.QUICSetWriteSecret:
				if i := levelIndex(e.Level); i >= 0 {
					k, _ := newKeys(e.Suite, append([]byte(nil), e.Data...))
					if e.Kind == tls.QUICSetReadSecret {
						s.sp[i].rkeys = k
					} else {
						s.sp[i].wkeys = k
					}
				}
			case tls.QUICWriteData:
				if i := levelIndex(e.Level); i >= 0 {
					s.sp[i].out = append(s.sp[i].out, e.Data...)
				}
			}
		}
	}
	out := func(s *sess, addr net.Addr) {
		for i, sp := range s.sp {
			for sp.wkeys != nil && (sp.sentUpTo < len(sp.out) || sp.ackPending) {
				var payload []byte
				if sp.ackPending {
					payload = ackFrame(sp)
					sp.ackPending = false
				}
				end := sp.sentUpTo + 1000
				if end > len(sp.out) {
					end = len(sp.out)
				}
				if end > sp.sentUpTo {
					f := appendVarint([]byte{0x06}, uint64(sp.sentUpTo))
					f = appendVarint(f, uint64(end-sp.sentUpTo))
					payload = append(append(payload, f...), sp.out[sp.sentUpTo:end]...)
					sp.sentUpTo = end
				}
				typ := byte(typeInitial)
				if i == 1 {
					typ = typeHandshake
				}
				send(s, addr, sealLong(typ, sp.wkeys, 1, s.dcid, s.scid, nil, sp.nextPN, payload))
				sp.nextPN++
			}
		}
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			d := append([]byte(nil), buf[:n]...)
			h, _, err := parseLong(d)
			if err != nil {
				continue
			}
			if h.version != 1 || so.noV1 {
				vn := []byte{0x80}
				vn = binary.BigEndian.AppendUint32(vn, 0)
				vn = append(append(append(vn, byte(len(h.scid))), h.scid...), byte(len(h.dcid)))
				vn = append(vn, h.dcid...)
				for _, v := range []uint32{0x6b3343cf, 1, 0xff00001d, 0x3a4a5a6a} {
					if v == 1 && so.noV1 {
						continue
					}
					vn = binary.BigEndian.AppendUint32(vn, v)
				}
				pc.WriteTo(vn, addr)
				continue
			}
			s := sessions[addr.String()]
			if s == nil {
				if h.typ != typeInitial || n < 1200 {
					continue
				}
				if so.retry && string(h.token) != "retry-token" {
					r := []byte{0xf0}
					r = binary.BigEndian.AppendUint32(r, 1)
					newCID := []byte("srvretry")
					r = append(append(append(r, byte(len(h.scid))), h.scid...), byte(len(newCID)))
					r = append(append(r, newCID...), "retry-token"...)
					r = append(r, make([]byte, 16)...) // integrity tag (not checked by the scanner)
					pc.WriteTo(r, addr)
					continue
				}
				s = &sess{scid: []byte("server01"), dcid: append([]byte(nil), h.scid...)}
				for i := range s.sp {
					s.sp[i] = &space{recvd: map[uint64]bool{}, inPend: map[uint64][]byte{}}
				}
				c, srv := initialKeys(h.dcid)
				s.sp[0].rkeys, s.sp[0].wkeys = c, srv
				s.tls = tls.QUICServer(&tls.QUICConfig{TLSConfig: cfg})
				s.tls.SetTransportParameters(transportParams(s.scid))
				s.tls.Start(context.Background())
				drain(s)
				sessions[addr.String()] = s
			}
			s.budget += 3 * n
			rest := d
			for len(rest) > 0 && rest[0]&0x80 != 0 {
				ph, r2, err := parseLong(rest)
				if err != nil {
					break
				}
				rest = r2
				i := 0
				if ph.typ == typeHandshake {
					i = 1
					s.validated = true
				}
				sp := s.sp[i]
				if sp.rkeys == nil {
					continue
				}
				pn, pt, err := ph.open(sp.rkeys)
				if err != nil {
					t.Errorf("server could not decrypt client packet: %v", err)
					continue
				}
				if !sp.recvd[pn] {
					sp.recvd[pn] = true
					sp.ackPending = true
				}
				for len(pt) > 0 {
					ft, k, _ := readVarint(pt)
					pt = pt[k:]
					if ft == 0x06 {
						off, a, _ := readVarint(pt)
						ln, b, _ := readVarint(pt[a:])
						data := pt[a+b : a+b+int(ln)]
						pt = pt[a+b+int(ln):]
						if off == sp.inOff {
							lvl := tls.QUICEncryptionLevelInitial
							if i == 1 {
								lvl = tls.QUICEncryptionLevelHandshake
							}
							if err := s.tls.HandleData(lvl, data); err != nil {
								// Report like a real server: CONNECTION_CLOSE with the alert.
								code := uint64(0x100 + 40)
								var ae tls.AlertError
								if ok := asAlert(err, &ae); ok {
									code = 0x100 + uint64(ae)
								}
								cc := appendVarint([]byte{0x1c}, code)
								cc = append(cc, 0, 0)
								pc.WriteTo(sealLong(typeInitial, s.sp[0].wkeys, 1, s.dcid, s.scid, nil, s.sp[0].nextPN, cc), addr)
								break
							}
							sp.inOff += ln
							drain(s)
						}
					} else if ft == 0x02 {
						for j := 0; j < 4; j++ {
							_, k, _ := readVarint(pt)
							pt = pt[k:]
						}
					} else if ft == 0x00 {
						continue
					} else {
						break
					}
				}
			}
			flushQueue(s, addr)
			out(s, addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func asAlert(err error, ae *tls.AlertError) bool { return errors.As(err, ae) }

func clientCfg(curves ...tls.CurveID) *tls.Config {
	return &tls.Config{ServerName: "quic.test", InsecureSkipVerify: true, NextProtos: DefaultALPN, MinVersion: tls.VersionTLS13, CurvePreferences: curves}
}

func TestHandshakeAgainstFake(t *testing.T) {
	cert := testChainSmall(t)
	ctx := context.Background()
	o := Options{Timeout: 5 * time.Second}

	port := fakeQUIC(t, cert, serverOpts{alpn: []string{"h3"}})
	addr := net.JoinHostPort("127.0.0.1", itoa(port))
	r, err := Handshake(ctx, addr, o, clientCfg())
	if err != nil {
		t.Fatal(err)
	}
	if r.State.NegotiatedProtocol != "h3" || len(r.State.PeerCertificates) != 2 || r.State.Version != tls.VersionTLS13 {
		t.Fatalf("%+v", r.State)
	}
	if tp := TransportParameters(r.PeerTransport); tp["max_idle_timeout"] != "10000 ms" {
		t.Errorf("transport parameters %v", tp)
	}
	// ML-KEM hybrid only: accepted by a default Go server.
	if _, err := Handshake(ctx, addr, o, clientCfg(tls.X25519MLKEM768)); err != nil {
		t.Errorf("mlkem: %v", err)
	}

	// Server restricted to P-256: X25519 alone must fail, P-256 succeed.
	port = fakeQUIC(t, cert, serverOpts{alpn: []string{"h3"}, curves: []tls.CurveID{tls.CurveP256}})
	addr = net.JoinHostPort("127.0.0.1", itoa(port))
	if _, err := Handshake(ctx, addr, o, clientCfg(tls.X25519)); err == nil || !strings.Contains(err.Error(), "TLS alert") {
		t.Errorf("x25519 against P-256-only server: %v", err)
	}
	if _, err := Handshake(ctx, addr, o, clientCfg(tls.CurveP256)); err != nil {
		t.Errorf("p256: %v", err)
	}

	// Retry.
	port = fakeQUIC(t, cert, serverOpts{alpn: []string{"h3"}, retry: true})
	r, err = Handshake(ctx, net.JoinHostPort("127.0.0.1", itoa(port)), o, clientCfg())
	if err != nil || !r.Retry {
		t.Fatalf("retry: %v %+v", err, r)
	}

	// ALPN mismatch.
	port = fakeQUIC(t, cert, serverOpts{alpn: []string{"smb"}})
	_, err = Handshake(ctx, net.JoinHostPort("127.0.0.1", itoa(port)), o, clientCfg())
	if err == nil || !strings.Contains(err.Error(), "no_application_protocol") {
		t.Errorf("alpn mismatch: %v", err)
	}
}

func TestVersionNegotiation(t *testing.T) {
	port := fakeQUIC(t, testChainSmall(t), serverOpts{alpn: []string{"h3"}})
	v, err := VersionNegotiation(context.Background(), net.JoinHostPort("127.0.0.1", itoa(port)), Options{Timeout: 2 * time.Second})
	if err != nil || len(v) != 4 || VersionName(v[0]) != "QUIC v2 (RFC 9369)" || VersionName(v[2]) != "draft-29" || !strings.Contains(VersionName(v[3]), "greasing") {
		t.Fatalf("%v %x", err, v)
	}
	port = fakeQUIC(t, testChainSmall(t), serverOpts{alpn: []string{"h3"}, noV1: true})
	_, err = Handshake(context.Background(), net.JoinHostPort("127.0.0.1", itoa(port)), Options{Timeout: 2 * time.Second}, clientCfg())
	if err == nil || !strings.Contains(err.Error(), "does not support QUIC v1") {
		t.Errorf("no v1: %v", err)
	}
}

func TestSilent(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pc.Close()
	_, err := Handshake(context.Background(), pc.LocalAddr().String(), Options{Timeout: 700 * time.Millisecond}, clientCfg())
	if err == nil || err.Error() != "no QUIC response" {
		t.Fatal(err)
	}
}

var smallCert tls.Certificate
var smallOnce sync.Once

func testChainSmall(t *testing.T) tls.Certificate {
	smallOnce.Do(func() { smallCert = testChain(t) })
	return smallCert
}

func itoa(i int) string { return strings.TrimSpace(big.NewInt(int64(i)).String()) }
