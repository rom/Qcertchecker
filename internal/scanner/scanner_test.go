package scanner

import (
	"context"
	"crypto/tls"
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

func TestPlan(t *testing.T) {
	jobs, err := Plan(Config{Targets: []string{"example.com, example.org:8443", "ssh://git.example.net", "10.0.0.0/31", "[2001:db8::1]:443", "https://x.example/path"}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, j := range jobs {
		got[net.JoinHostPort(j.Host, strconv.Itoa(j.Port))+"/"+j.Proto] = true
	}
	for _, want := range []string{"example.com:22/", "example.com:443/", "example.org:8443/", "git.example.net:22/ssh", "10.0.0.1:443/", "[2001:db8::1]:443/", "x.example:443/"} {
		if !got[want] {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	if _, err := Plan(Config{Targets: []string{"a.example"}, Ports: "70000"}); err == nil {
		t.Error("bad port accepted")
	}
	if j, _ := Plan(Config{Targets: []string{"a.example"}, Ports: "common"}); len(j) < 10 {
		t.Error("common ports")
	}
}

func TestRunTLS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	var logs, done int
	res, err := Run(context.Background(), Config{Targets: []string{srv.Listener.Addr().String()}, Timeout: 3 * time.Second},
		Progress{OnLog: func(string) { logs++ }, OnDone: func(model.ServiceResult) { done++ }})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Services) != 1 || done != 1 || logs == 0 {
		t.Fatalf("services %d done %d logs %d", len(res.Services), done, logs)
	}
	s := res.Services[0]
	if s.Protocol != "tls" || s.TLS == nil || s.Quantum == nil {
		t.Fatalf("%+v", s)
	}
	if s.Quantum.KeyExchange != model.QuantumHybrid {
		t.Errorf("expected hybrid PQ kex, got %s", s.Quantum.KeyExchange)
	}
	// httptest's certificate is self-signed: graded T, otherwise A+
	// (TLS 1.2/1.3 only, PQ key exchange) except for missing HSTS → A-.
	if s.Grade != "T" || s.GradeIfTrusted != "A-" {
		t.Errorf("grade %s/%s caps %v findings %+v", s.Grade, s.GradeIfTrusted, s.GradeCaps, s.Findings)
	}
	if s.TLSVersion != "TLS 1.3" || s.TLS.HTTP == nil || s.TLS.HTTP.Status != 200 {
		t.Errorf("tls version %q http %+v", s.TLSVersion, s.TLS.HTTP)
	}
	vs := map[string]string{}
	for _, v := range s.TLS.Vulnerabilities {
		vs[v.ID] = v.Status
	}
	for _, id := range []string{"heartbleed", "ccs-injection", "robot", "grease", "version-intolerance", "poodle", "crime", "sweet32"} {
		if vs[id] != model.VulnNotVulnerable {
			t.Errorf("%s: %q (all %v)", id, vs[id], vs)
		}
	}
	if len(s.TLS.Simulations) < 10 || s.TLS.Simulations[0].Error != "" || s.TLS.Simulations[0].Group != "X25519MLKEM768" {
		t.Errorf("simulations %+v", s.TLS.Simulations)
	}
}

func TestGrade(t *testing.T) {
	pq := &model.QuantumSummary{KeyExchange: model.QuantumHybrid}
	if g := Grade(nil, pq); g != "A+" {
		t.Error(g)
	}
	if g := Grade([]model.Finding{{Severity: model.SevLow, Category: "quantum"}}, &model.QuantumSummary{KeyExchange: model.QuantumVulnerable}); g != "A" {
		t.Error(g)
	}
	if g := Grade([]model.Finding{{Severity: model.SevLow, Category: "cipher"}}, pq); g != "A-" {
		t.Error(g)
	}
	if g := Grade([]model.Finding{{Severity: model.SevCritical}}, pq); g != "F" {
		t.Error(g)
	}
}

func TestClosed(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	res, _ := Run(context.Background(), Config{Targets: []string{addr}, Timeout: time.Second}, Progress{})
	if res.Services[0].Protocol != "closed" {
		t.Errorf("%+v", res.Services[0])
	}
}
