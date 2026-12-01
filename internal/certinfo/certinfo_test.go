package certinfo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

func TestExpiryLimits(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	at := func(days int) *time.Time { x := now.Add(time.Duration(days)*24*time.Hour + time.Hour); return &x }
	cases := []struct {
		days       int
		warn, crit int
		want       model.Severity
	}{
		{100, 0, 0, model.SevOK},
		{20, 0, 0, model.SevMedium},   // default soft 30
		{5, 0, 0, model.SevHigh},      // default hard 7
		{50, 60, 14, model.SevMedium}, // custom soft
		{10, 60, 14, model.SevHigh},   // custom hard
		{10, 5, 2, model.SevOK},
		{-1, 0, 0, model.SevCritical},
	}
	for _, c := range cases {
		f := ExpiryFindings("Certificate", nil, at(c.days), Options{Now: now, ExpiryWarnDays: c.warn, ExpiryCritDays: c.crit})
		if len(f) != 1 || f[0].Severity != c.want || f[0].Category != "expiry" {
			t.Errorf("days %d limits %d/%d: %+v", c.days, c.warn, c.crit, f)
		}
	}
	if ExpiryFindings("x", nil, nil, Options{}) != nil {
		t.Error("nil notAfter")
	}
}

func TestWildcard(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, c := range []struct {
		names []string
		sev   model.Severity
	}{{[]string{"*.example.com"}, model.SevLow}, {[]string{"*.com"}, model.SevMedium}, {[]string{"www.example.com"}, ""}} {
		tm := &x509.Certificate{SerialNumber: big.NewInt(1 << 62), Subject: pkix.Name{CommonName: "x"}, DNSNames: c.names,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(100 * 24 * time.Hour)}
		der, _ := x509.CreateCertificate(rand.Reader, tm, tm, &k.PublicKey, k)
		cert, _ := x509.ParseCertificate(der)
		ci := AnalyzeCertificate(cert, Options{})
		var worst model.Severity
		for _, f := range ci.Findings {
			if f.Title == "Wildcard certificate" || len(f.Title) > 9 && f.Title[:9] == "Malformed" {
				if worst == "" || f.Severity.Rank() > worst.Rank() {
					worst = f.Severity
				}
			}
		}
		if worst != c.sev {
			t.Errorf("%v: got %q want %q (%+v)", c.names, worst, c.sev, ci.Findings)
		}
	}
}
