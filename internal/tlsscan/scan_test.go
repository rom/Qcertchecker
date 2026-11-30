package tlsscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

func startServer(t *testing.T, cfg *tls.Config) (string, int, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = cfg
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	host, ps, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(ps)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return host, port, pool
}

func TestScanGoServer(t *testing.T) {
	host, port, pool := startServer(t, &tls.Config{MinVersion: tls.VersionTLS10})
	var logs []string
	s := New(host, "", port, Options{Timeout: 3 * time.Second, Roots: pool, SNI: "example.com", Log: func(l string) { logs = append(logs, l) }})
	res, err := s.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	sup := map[string]bool{}
	for _, p := range res.Protocols {
		sup[p.Name] = p.Supported
	}
	for _, want := range []string{"TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"} {
		if !sup[want] {
			t.Errorf("%s not detected: %+v", want, res.Protocols)
		}
	}
	if sup["SSLv3"] || sup["SSLv2"] {
		t.Errorf("SSLv3/SSLv2 wrongly detected")
	}
	n13 := 0
	for _, cs := range res.CipherSuites {
		if cs.Protocol == "TLS 1.3" {
			n13++
		}
	}
	if n13 != 3 {
		t.Errorf("expected 3 TLS 1.3 suites, got %d", n13)
	}
	if len(res.CipherSuites) < 10 {
		t.Errorf("too few suites: %d", len(res.CipherSuites))
	}
	pq := false
	for _, g := range res.Groups {
		if g.Name == "X25519MLKEM768" && g.Quantum == model.QuantumHybrid {
			pq = true
		}
	}
	if !pq {
		t.Errorf("X25519MLKEM768 not detected: %+v", res.Groups)
	}
	if len(res.Chains) == 0 || len(res.Chains[0]) == 0 {
		t.Fatalf("no chain")
	}
	if res.ChainTrusted == nil || !*res.ChainTrusted {
		t.Errorf("chain should verify against test pool: %s", res.ChainError)
	}
	if res.SecureReneg == nil || !*res.SecureReneg {
		t.Errorf("secure renegotiation not detected")
	}
	if res.FallbackSCSV == nil || !*res.FallbackSCSV {
		t.Errorf("fallback SCSV should be supported by Go: %v", res.FallbackSCSV)
	}
	if len(res.ALPN) == 0 {
		t.Errorf("ALPN not detected")
	}
	t.Logf("conns=%d logs=%v groups=%v sigs=%v alpn=%v", s.Connections(), logs, res.Groups, res.SigSchemes, res.ALPN)
	for _, cs := range res.CipherSuites {
		t.Logf("%s %s %s %s", cs.Protocol, cs.Name, cs.Strength, cs.KexDetail)
	}
}

func TestScanClosedPort(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	_, err := New("127.0.0.1", "", port, Options{Timeout: time.Second}).Scan(context.Background())
	if err == nil {
		t.Fatal("expected error for closed port")
	}
}
