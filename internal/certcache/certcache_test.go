package certcache

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

func cert(fp, subject, issuer string, sans []string, notAfter time.Time, keyBits int) model.CertInfo {
	nb := notAfter.Add(-90 * 24 * time.Hour)
	return model.CertInfo{Kind: "x509-certificate", FingerprintSHA256: fp, Subject: subject, Issuer: issuer, SANs: sans,
		NotBefore: &nb, NotAfter: &notAfter, KeyAlgorithm: "ECDSA", KeyFamily: "EC", KeyBits: keyBits, SPKISHA256: fp + "-spki"}
}

func result(c model.CertInfo) *model.ScanResult {
	return &model.ScanResult{Services: []model.ServiceResult{{Host: "example.com", Port: 443, TLS: &model.TLSResult{Chains: [][]model.CertInfo{{c}}}}}}
}

func TestLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := cert("AA:AA:AA:AA:AA", "CN=example.com", "CN=CA1", []string{"DNS:example.com"}, t0.AddDate(0, 3, 0), 256)

	r := result(a)
	s.Apply(r, t0)
	if c := r.Services[0].TLS.Chains[0][0].Change; c == nil || c.Status != model.ChangeNew || c.CacheKey != "example.com:443#tls:EC" {
		t.Fatalf("first: %+v", c)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	s, _ = Open(path) // reload from disk
	r = result(a)
	s.Apply(r, t0.Add(time.Hour))
	if c := r.Services[0].TLS.Chains[0][0].Change; c.Status != model.ChangeUnchanged {
		t.Fatalf("second: %+v", c)
	}

	// Renewal: same identity, new fingerprint, later expiry.
	b := cert("BB:BB:BB:BB:BB", "CN=example.com", "CN=CA1", []string{"DNS:example.com"}, t0.AddDate(0, 6, 0), 256)
	r = result(b)
	s.Apply(r, t0.Add(2*time.Hour))
	c := r.Services[0].TLS.Chains[0][0].Change
	if c.Status != model.ChangeChanged || !c.Renewal || c.PreviousFingerprint != "AA:AA:AA:AA:AA" {
		t.Fatalf("renewal: %+v", c)
	}
	if f := r.Services[0].Findings; len(f) != 1 || f[0].Severity != model.SevInfo || f[0].Category != "change" {
		t.Fatalf("renewal finding: %+v", f)
	}

	// Issuer change and a removed name: identity change → medium.
	d := cert("CC:CC:CC:CC:CC", "CN=example.com", "CN=Other CA", nil, t0.AddDate(0, 9, 0), 384)
	r = result(d)
	s.Apply(r, t0.Add(3*time.Hour))
	c = r.Services[0].TLS.Chains[0][0].Change
	if c.Status != model.ChangeChanged || c.Renewal {
		t.Fatalf("identity change: %+v", c)
	}
	if r.Services[0].Findings[0].Severity != model.SevMedium {
		t.Fatalf("expected medium: %+v", r.Services[0].Findings)
	}
	if e := s.Entries()[0]; len(e.History) != 2 || e.History[0].FingerprintSHA256 != "BB:BB:BB:BB:BB" {
		t.Fatalf("history: %+v", e.History)
	}

	// Exclusion drops the entry and marks future observations.
	if n := s.AddExclude("example.com"); n != 1 {
		t.Fatalf("exclude dropped %d", n)
	}
	r = result(d)
	s.Apply(r, t0.Add(4*time.Hour))
	if c := r.Services[0].TLS.Chains[0][0].Change; c.Status != model.ChangeExcluded || len(s.Entries()) != 0 {
		t.Fatalf("excluded: %+v", c)
	}
	if !s.RemoveExclude("example.com") || s.RemoveExclude("nope") {
		t.Fatal("RemoveExclude")
	}
}

func TestMatch(t *testing.T) {
	sans := []string{"DNS:www.example.com", "DNS:*.lab.example.com"}
	cases := []struct {
		p    string
		want bool
	}{
		{"example.com:443", true},
		{"example.com", true},
		{"*.example.com", true},
		{"cn=www.*", true},
		{"cn=mail.*", false},
		{"san=*.lab.example.com", true},
		{"fp=ab12cd34", true},
		{"AB:12:CD:34", true},
		{"fp=ab12", false}, // too short
		{"key=example.com:443#tls:*", true},
		{"other.org", false},
	}
	for _, c := range cases {
		got := Match(c.p, "example.com:443#tls:EC", "example.com:443", "AB:12:CD:34:EF:00", "CN=www.example.com,O=Ex", sans)
		if got != c.want {
			t.Errorf("Match(%q) = %v", c.p, got)
		}
	}
}

func TestFilesAndPrivateKeys(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "c.json"))
	r := &model.ScanResult{Files: []model.FileResult{{Name: "k.pem", Items: []model.CertInfo{{Kind: "private-key", FingerprintSHA256: "11:22", PEM: "SECRET"}}}}}
	s.Apply(r, time.Now())
	if e := s.Entries(); len(e) != 1 || e[0].PEM != "" || e[0].Key != "file:k.pem#1" {
		t.Fatalf("private key PEM must never be cached: %+v", e)
	}
	if s.Clear() != 1 || len(s.Entries()) != 0 {
		t.Fatal("clear")
	}
}
