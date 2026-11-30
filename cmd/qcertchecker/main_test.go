package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeCert(t *testing.T, days int) string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tm := &x509.Certificate{SerialNumber: big.NewInt(1 << 62), Subject: pkix.Name{CommonName: "cli.example"},
		DNSNames: []string{"cli.example"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(time.Duration(days) * 24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tm, tm, &k.PublicKey, k)
	p := filepath.Join(t.TempDir(), "c.pem")
	os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	return p
}

func TestCLIFile(t *testing.T) {
	p := writeCert(t, 200)
	var out, errb bytes.Buffer
	if code := run([]string{"-f", p, "--format", "json"}, nil, &out, &errb); code != 0 {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), `"keyAlgorithm": "ECDSA"`) {
		t.Fatalf("json output: %s", out.String())
	}
	out.Reset()
	if code := run([]string{"-f", p, "--fail-on", "medium"}, nil, &out, &errb); code != 2 {
		t.Fatalf("self-signed leaf should trip --fail-on medium, got %d", code)
	}
	if code := run([]string{"-f", p, "--fail-on", "critical", "--no-color"}, nil, &out, &errb); code != 0 {
		t.Fatalf("code %d", code)
	}
	if !strings.Contains(out.String(), "cli.example") {
		t.Fatal("text output missing subject")
	}
}

func TestCLIStdinAndOutFile(t *testing.T) {
	data, _ := os.ReadFile(writeCert(t, -1))
	o := filepath.Join(t.TempDir(), "r.html")
	var out, errb bytes.Buffer
	if code := run([]string{"-f", "-", "-o", o, "-q"}, bytes.NewReader(data), &out, &errb); code != 0 {
		t.Fatalf("code %d %s", code, errb.String())
	}
	b, _ := os.ReadFile(o)
	if !strings.Contains(string(b), "<!doctype html>") || !strings.Contains(string(b), "Certificate expired") {
		t.Fatal("html report content")
	}
}

func TestCLIMisc(t *testing.T) {
	var out, errb bytes.Buffer
	if run([]string{"--version"}, nil, &out, &errb) != 0 || !strings.HasPrefix(out.String(), "qcertchecker") {
		t.Fatal("version")
	}
	if run(nil, nil, &out, &errb) != 1 {
		t.Fatal("no args should fail with usage")
	}
	if run([]string{"--fail-on", "bogus", "-f", "x"}, nil, &out, &errb) != 1 {
		t.Fatal("bad fail-on")
	}
	if run([]string{"--format", "nope", "-f", "/nonexistent"}, nil, &out, &errb) != 1 {
		t.Fatal("bad format")
	}
	got := reorder([]string{"example.com", "-p", "443", "--quick", "b.example"})
	if strings.Join(got, " ") != "-p 443 --quick example.com b.example" {
		t.Fatalf("reorder: %v", got)
	}
}
