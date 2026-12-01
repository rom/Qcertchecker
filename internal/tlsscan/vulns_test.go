package tlsscan

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/rom/qcertchecker/internal/model"
	"github.com/rom/qcertchecker/internal/tlsreg"
)

// fakeTLS12 is a minimal, deliberately broken TLS 1.2 server: it answers
// any ClientHello with ServerHello (TLS_RSA_WITH_AES_128_GCM_SHA256,
// heartbeat extension acknowledged), Certificate and ServerHelloDone, then
// hands the connection to after() to emulate a vulnerability.
func fakeTLS12(t *testing.T, after func(c net.Conn, key *rsa.PrivateKey)) int {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	tm := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tm, tm, &key.PublicKey, key)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				hdr := make([]byte, 5)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				body := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
				io.ReadFull(c, body)
				// ServerHello
				var sh bytes.Buffer
				sh.Write([]byte{0x03, 0x03})
				sh.Write(make([]byte, 32))
				sh.WriteByte(0)
				sh.Write([]byte{0x00, 0x9c, 0x00})
				ext := []byte{0x00, 0x0f, 0x00, 0x01, 0x01, 0xff, 0x01, 0x00, 0x01, 0x00}
				sh.Write([]byte{0, byte(len(ext))})
				sh.Write(ext)
				var msgs bytes.Buffer
				hs := func(typ byte, b []byte) {
					msgs.WriteByte(typ)
					msgs.Write([]byte{byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))})
					msgs.Write(b)
				}
				hs(2, sh.Bytes())
				cert := append([]byte{byte(len(der) >> 16), byte(len(der) >> 8), byte(len(der))}, der...)
				hs(11, append([]byte{byte(len(cert) >> 16), byte(len(cert) >> 8), byte(len(cert))}, cert...))
				hs(14, nil)
				c.Write(record(22, 0x0303, msgs.Bytes()))
				after(c, key)
			}(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func readRec(c net.Conn) (byte, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return 0, nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
	_, err := io.ReadFull(c, b)
	return hdr[0], b, err
}

func scanner(port int) *Scanner {
	return New("127.0.0.1", "", port, Options{Timeout: 2 * time.Second})
}

func TestHeartbleedVulnerable(t *testing.T) {
	port := fakeTLS12(t, func(c net.Conn, _ *rsa.PrivateKey) {
		if typ, _, err := readRec(c); err == nil && typ == 24 {
			c.Write(record(24, 0x0303, append([]byte{2, 0, 0x40}, make([]byte, 64+16)...))) // "leaks" zeros
		}
	})
	if v := scanner(port).testHeartbleed(context.Background(), tlsreg.VersionTLS12); v.Status != model.VulnVulnerable {
		t.Fatalf("%+v", v)
	}
}

func TestHeartbleedPatched(t *testing.T) {
	port := fakeTLS12(t, func(c net.Conn, _ *rsa.PrivateKey) { readRec(c); time.Sleep(3 * time.Second) })
	s := scanner(port)
	s.opts.Timeout = time.Second
	if v := s.testHeartbleed(context.Background(), tlsreg.VersionTLS12); v.Status != model.VulnNotVulnerable {
		t.Fatalf("%+v", v)
	}
}

func TestCCSInjection(t *testing.T) {
	// Vulnerable: silently accepts the early CCS, then fails "decryption".
	vuln := fakeTLS12(t, func(c net.Conn, _ *rsa.PrivateKey) {
		readRec(c)
		readRec(c)
		c.Write(record(21, 0x0303, []byte{2, 20}))
	})
	s := scanner(vuln)
	s.opts.Timeout = time.Second
	if v := s.testCCSInjection(context.Background(), tlsreg.VersionTLS12); v.Status != model.VulnVulnerable {
		t.Fatalf("vulnerable server: %+v", v)
	}
	// Patched: unexpected_message right away.
	ok := fakeTLS12(t, func(c net.Conn, _ *rsa.PrivateKey) {
		readRec(c)
		c.Write(record(21, 0x0303, []byte{2, 10}))
	})
	if v := scanner(ok).testCCSInjection(context.Background(), tlsreg.VersionTLS12); v.Status != model.VulnNotVulnerable {
		t.Fatalf("patched server: %+v", v)
	}
}

// robotServer decrypts the ClientKeyExchange and answers bad_record_mac
// for well-formed padding but handshake_failure otherwise — an oracle.
func robotServer(oracle bool) func(c net.Conn, key *rsa.PrivateKey) {
	return func(c net.Conn, key *rsa.PrivateKey) {
		typ, body, err := readRec(c)
		if err != nil || typ != 22 || len(body) < 6 {
			return
		}
		ct := body[6:]
		m := new(big.Int).Exp(new(big.Int).SetBytes(ct), key.D, key.N).FillBytes(make([]byte, (key.N.BitLen()+7)/8))
		good := m[0] == 0 && m[1] == 2 && bytes.IndexByte(m[2:], 0) == len(m)-2-49 && m[len(m)-48] == 3 && m[len(m)-47] == 3
		readRec(c)
		readRec(c)
		if good || !oracle {
			c.Write(record(21, 0x0303, []byte{2, 20}))
		} else {
			c.Write(record(21, 0x0303, []byte{2, 40}))
		}
	}
}

func TestROBOT(t *testing.T) {
	if v := scanner(fakeTLS12(t, robotServer(true))).testROBOT(context.Background(), tlsreg.VersionTLS12); v.Status != model.VulnVulnerable {
		t.Fatalf("oracle server: %+v", v)
	}
	if v := scanner(fakeTLS12(t, robotServer(false))).testROBOT(context.Background(), tlsreg.VersionTLS12); v.Status != model.VulnNotVulnerable {
		t.Fatalf("safe server: %+v", v)
	}
}

func TestGoServerProbes(t *testing.T) {
	host, port, _ := startServer(t, &tls.Config{MinVersion: tls.VersionTLS12})
	s := New(host, "", port, Options{Timeout: 3 * time.Second})
	ctx := context.Background()
	for _, v := range []model.Vulnerability{s.testGREASE(ctx, tlsreg.VersionTLS13), s.testVersionIntolerance(ctx, tlsreg.VersionTLS12),
		s.testCCSInjection(ctx, tlsreg.VersionTLS12), s.testHeartbleed(ctx, tlsreg.VersionTLS12)} {
		if v.Status != model.VulnNotVulnerable {
			t.Errorf("%s: %+v", v.ID, v)
		}
	}
	sims := s.simulate(ctx)
	if len(sims) != len(clientProfiles) {
		t.Fatal("simulation count")
	}
	byName := map[string]model.ClientSim{}
	for _, x := range sims {
		byName[x.Client] = x
	}
	if c := byName["Chrome 131 / Edge 131"]; c.Protocol != "TLS 1.3" || c.Quantum != model.QuantumHybrid {
		t.Errorf("chrome: %+v", c)
	}
	if c := byName["Java 8"]; c.Protocol != "TLS 1.2" {
		t.Errorf("java 8: %+v", c)
	}
	if c := byName["IE 6 / Windows XP (SSLv3)"]; c.Error == "" {
		t.Errorf("IE6 should fail: %+v", c)
	}
	h := s.probeHTTP(ctx)
	if h.Error != "" || h.Status != 200 {
		t.Errorf("http: %+v", h)
	}
}
