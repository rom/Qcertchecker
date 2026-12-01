package chaincheck

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serial int64 = 100

func mk(t *testing.T, tm *x509.Certificate, parent *ca) *ca {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial++
	tm.SerialNumber = big.NewInt(serial)
	if tm.NotBefore.IsZero() {
		tm.NotBefore = now.Add(-24 * time.Hour)
	}
	if tm.NotAfter.IsZero() {
		tm.NotAfter = now.Add(365 * 24 * time.Hour)
	}
	signer, signerKey := tm, k
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tm, signer, &k.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &ca{c, k}
}

func caTmpl(cn string) *x509.Certificate {
	return &x509.Certificate{Subject: pkix.Name{CommonName: cn}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
}

func leafTmpl(aia string) *x509.Certificate {
	tm := &x509.Certificate{Subject: pkix.Name{CommonName: "www.example.com"}, DNSNames: []string{"www.example.com"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotAfter: now.Add(90 * 24 * time.Hour)}
	if aia != "" {
		tm.IssuingCertificateURL = []string{aia}
	}
	return tm
}

func titles(r Result) string {
	var s []string
	for _, f := range r.Findings {
		s = append(s, f.Title)
	}
	return strings.Join(s, " | ")
}

func setup(t *testing.T) (root, inter *ca, roots *x509.CertPool) {
	root = mk(t, caTmpl("Test Root"), nil)
	inter = mk(t, caTmpl("Test Intermediate"), root)
	roots = x509.NewCertPool()
	roots.AddCert(root.cert)
	return
}

func TestCompleteChain(t *testing.T) {
	root, inter, roots := setup(t)
	leaf := mk(t, leafTmpl(""), inter)
	r := Analyze(context.Background(), []*x509.Certificate{leaf.cert, inter.cert}, Options{Roots: roots, Now: now, ForTLS: true})
	if !r.Trusted || !r.TrustedAsServed || r.Missing || len(r.Findings) != 0 {
		t.Fatalf("%+v %s", r, titles(r))
	}
	// Root included, duplicate intermediate and an unrelated certificate.
	other := mk(t, caTmpl("Unrelated CA"), nil)
	r = Analyze(context.Background(), []*x509.Certificate{leaf.cert, other.cert, inter.cert, inter.cert, root.cert}, Options{Roots: roots, Now: now})
	for _, want := range []string{"Duplicate certificate in chain", "Root certificate included", "Extraneous certificate in chain", "Chain order incorrect"} {
		if !strings.Contains(titles(r), want) {
			t.Errorf("missing %q in %s", want, titles(r))
		}
	}
}

func TestMissingIntermediateAIA(t *testing.T) {
	_, inter, roots := setup(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(inter.cert.Raw) }))
	defer srv.Close()
	leaf := mk(t, leafTmpl(srv.URL+"/ca.crt"), inter)
	r := Analyze(context.Background(), []*x509.Certificate{leaf.cert}, Options{Roots: roots, Now: now, FetchAIA: true})
	if !r.Missing || r.TrustedAsServed || !r.Trusted || len(r.Fetched) != 1 || !strings.Contains(titles(r), "Missing intermediate certificate") {
		t.Fatalf("%+v %s", r, titles(r))
	}
	// Without AIA fetching: still reported, not trusted.
	r = Analyze(context.Background(), []*x509.Certificate{leaf.cert}, Options{Roots: roots, Now: now})
	if !r.Missing || r.Trusted || !strings.Contains(r.Findings[0].Detail, srv.URL) {
		t.Fatalf("%+v", r)
	}
}

func TestIntermediateProblems(t *testing.T) {
	root, _, roots := setup(t)
	notCA := mk(t, &x509.Certificate{Subject: pkix.Name{CommonName: "Not A CA"}, KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}, root)
	leaf := mk(t, leafTmpl(""), notCA)
	r := Analyze(context.Background(), []*x509.Certificate{leaf.cert, notCA.cert}, Options{Roots: roots, Now: now})
	for _, want := range []string{"Intermediate is not a CA certificate", "Intermediate without keyCertSign"} {
		if !strings.Contains(titles(r), want) {
			t.Errorf("missing %q in %s", want, titles(r))
		}
	}
	expTm := caTmpl("Expired Intermediate")
	expTm.NotBefore, expTm.NotAfter = now.Add(-400*24*time.Hour), now.Add(-time.Hour)
	expired := mk(t, expTm, root)
	leaf2 := mk(t, leafTmpl(""), expired)
	r = Analyze(context.Background(), []*x509.Certificate{leaf2.cert, expired.cert}, Options{Roots: roots, Now: now})
	if !strings.Contains(titles(r), "Expired intermediate certificate") {
		t.Errorf("expired: %s", titles(r))
	}
	ekuTm := caTmpl("Email-only CA")
	ekuTm.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}
	emailCA := mk(t, ekuTm, root)
	leaf3 := mk(t, leafTmpl(""), emailCA)
	r = Analyze(context.Background(), []*x509.Certificate{leaf3.cert, emailCA.cert}, Options{Roots: roots, Now: now, ForTLS: true})
	if !strings.Contains(titles(r), "Intermediate EKU excludes serverAuth") {
		t.Errorf("eku: %s", titles(r))
	}
	pl := caTmpl("PathLen0 CA")
	pl.MaxPathLenZero = true
	pl0 := mk(t, pl, root)
	sub := mk(t, caTmpl("Sub CA"), pl0)
	leaf4 := mk(t, leafTmpl(""), sub)
	r = Analyze(context.Background(), []*x509.Certificate{leaf4.cert, sub.cert, pl0.cert}, Options{Roots: roots, Now: now})
	if !strings.Contains(titles(r), "Path length constraint violated") {
		t.Errorf("pathlen: %s", titles(r))
	}
}

func TestDistrustedAndWrongIssuer(t *testing.T) {
	root, inter, roots := setup(t)
	tc := caTmpl("TrustCor Secure Intermediate")
	tc.Subject.Organization = []string{"TrustCor Systems"}
	tcCA := mk(t, tc, root)
	leaf := mk(t, leafTmpl(""), tcCA)
	r := Analyze(context.Background(), []*x509.Certificate{leaf.cert, tcCA.cert}, Options{Roots: roots, Now: now})
	if !strings.Contains(titles(r), "Distrusted CA in chain") {
		t.Errorf("distrust: %s", titles(r))
	}
	// Same subject name, different key: a re-keyed intermediate.
	rekeyed := mk(t, caTmpl("Test Intermediate"), root)
	leaf2 := mk(t, leafTmpl(""), inter)
	r = Analyze(context.Background(), []*x509.Certificate{leaf2.cert, rekeyed.cert}, Options{Roots: roots, Now: now})
	if !strings.Contains(titles(r), "Signature does not verify against the next certificate") {
		t.Errorf("rekey: %s", titles(r))
	}
}
