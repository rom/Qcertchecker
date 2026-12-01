package tlsscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A server that sends only its leaf; the intermediate is published at the
// leaf's AIA caIssuers URL.
func TestMissingIntermediateViaAIA(t *testing.T) {
	mk := func(tm, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if parent == nil {
			parent, parentKey = tm, k
		}
		der, err := x509.CreateCertificate(rand.Reader, tm, parent, &k.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c, k
	}
	nb, na := time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour)
	root, rootKey := mk(&x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "AIA Test Root"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: nb, NotAfter: na.Add(time.Hour)}, nil, nil)
	inter, interKey := mk(&x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "AIA Test Intermediate"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: nb, NotAfter: na.Add(time.Hour)}, root, rootKey)
	aia := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(inter.Raw) }))
	defer aia.Close()
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "example.com"},
		DNSNames: []string{"example.com"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: nb, NotAfter: na,
		IssuingCertificateURL: []string{aia.URL + "/inter.crt"}}, inter, &leafKey.PublicKey, interKey)

	host, port, _ := startServer(t, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}})
	roots := x509.NewCertPool()
	roots.AddCert(root)
	res, err := New(host, "", port, Options{Timeout: 3 * time.Second, Quick: true, Roots: roots, SNI: "example.com", FetchAIA: true}).Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.MissingIntermediates) != 1 || res.MissingIntermediates[0].CommonName != "AIA Test Intermediate" {
		t.Fatalf("missing intermediates: %+v", res.MissingIntermediates)
	}
	if res.ChainTrusted == nil || !*res.ChainTrusted || !strings.Contains(res.ChainError, "AIA") {
		t.Fatalf("trust %v %q", res.ChainTrusted, res.ChainError)
	}
	found := false
	for _, f := range res.Chains[0][0].Findings {
		if f.Title == "Missing intermediate certificate" {
			found = true
		}
	}
	if !found {
		t.Fatalf("finding missing: %+v", res.Chains[0][0].Findings)
	}
}
