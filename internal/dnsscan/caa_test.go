package dnsscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"
)

func caaRDATA(flags byte, tag, value string) []byte {
	return append(append([]byte{flags, byte(len(tag))}, tag...), value...)
}

func TestCAATreeClimbing(t *testing.T) {
	fakeAD = true
	defer func() { fakeAD = false }()
	addr := fakeDNS(t, func(name string, qtype, _ uint16, _ bool) (int, bool, []RR, []RR) {
		if qtype == TypeCAA && name == "example.com." {
			return 0, true, []RR{
				mkRR(name, TypeCAA, caaRDATA(0, "issue", "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/1")),
				mkRR(name, TypeCAA, caaRDATA(0, "issuewild", ";")),
				mkRR(name, TypeCAA, caaRDATA(0, "iodef", "mailto:security@example.com")),
			}, nil
		}
		return 0, true, nil, nil
	})
	o := Options{Resolver: addr, Timeout: 2 * time.Second}
	r, err := LookupCAA(context.Background(), "www.shop.example.com", o)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Found || r.FoundAt != "example.com" || !r.DNSSEC || len(r.Records) != 3 || r.Records[0].Tag != "issue" {
		t.Fatalf("%+v", r)
	}
	if !CAAAuthorizes(r, []string{"letsencrypt.org"}, false) {
		t.Error("Let's Encrypt should be authorized")
	}
	if CAAAuthorizes(r, []string{"letsencrypt.org"}, true) {
		t.Error("issuewild ; forbids wildcards")
	}
	if CAAAuthorizes(r, []string{"digicert.com"}, false) {
		t.Error("DigiCert must not be authorized")
	}
	none, _ := LookupCAA(context.Background(), "other.org", o)
	if none.Found || !CAAAuthorizes(none, []string{"x"}, false) {
		t.Fatalf("no CAA: %+v", none)
	}
}

func selfCert(t *testing.T, org string, ca bool, parent *x509.Certificate, pk *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{Organization: []string{org}, CommonName: org},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: ca, BasicConstraintsValid: true}
	signer, signerKey := tpl, k
	if parent != nil {
		signer, signerKey = parent, pk
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &k.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k
}

func TestTLSAMatching(t *testing.T) {
	ca, caKey := selfCert(t, "Let's Encrypt", true, nil, nil)
	leaf, _ := selfCert(t, "mail.example.com", false, ca, caKey)
	chain := []*x509.Certificate{leaf, ca}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	caSPKI := sha256.Sum256(ca.RawSubjectPublicKeyInfo)
	addr := fakeDNS(t, func(name string, qtype, _ uint16, _ bool) (int, bool, []RR, []RR) {
		if qtype == TypeTLSA && name == "_25._tcp.mail.example.com." {
			return 0, true, []RR{
				mkRR(name, TypeTLSA, append([]byte{3, 1, 1}, spki[:]...)),
				mkRR(name, TypeTLSA, append([]byte{2, 1, 1}, caSPKI[:]...)),
				mkRR(name, TypeTLSA, append([]byte{3, 1, 1}, make([]byte, 32)...)), // stale
			}, nil
		}
		return 0, true, nil, nil
	})
	r, err := LookupTLSA(context.Background(), "mail.example.com", 25, Options{Resolver: addr, Timeout: 2 * time.Second})
	if err != nil || len(r.Records) != 3 || r.DNSSEC {
		t.Fatalf("%+v %v", r, err)
	}
	MatchTLSA(r, chain)
	if !r.Matched || !r.Records[0].Matches || !r.Records[1].Matches || r.Records[2].Matches {
		t.Fatalf("%+v", r.Records)
	}
	if r.Records[0].Data != hex.EncodeToString(spki[:]) || UsageName(3) != "DANE-EE" {
		t.Error("data/usage name")
	}
	if d := CADomains(chain); len(d) == 0 || d[0] != "letsencrypt.org" {
		t.Errorf("CA domains %v", d)
	}
	if !strings.Contains(strings.Join(CADomains([]*x509.Certificate{{Issuer: pkix.Name{Organization: []string{"DigiCert Inc"}}}}), ","), "digicert.com") {
		t.Error("digicert mapping")
	}
}
