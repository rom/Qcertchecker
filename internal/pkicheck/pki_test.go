package pkicheck

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type pki struct {
	ca, leaf, responder *x509.Certificate
	caKey, respKey      *ecdsa.PrivateKey
}

func newPKI(t *testing.T, srv string, mustStaple bool) *pki {
	now := time.Now()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lt := &x509.Certificate{SerialNumber: big.NewInt(4242), Subject: pkix.Name{CommonName: "www.example.com"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(90 * 24 * time.Hour), OCSPServer: []string{srv + "/ocsp"}, CRLDistributionPoints: []string{srv + "/crl"}}
	if mustStaple {
		v, _ := asn1.Marshal([]int{5})
		lt.ExtraExtensions = append(lt.ExtraExtensions, pkix.Extension{Id: oidMustStaple, Value: v})
	}
	// Two embedded SCTs (from two logs).
	var list []byte
	for i := byte(1); i <= 2; i++ {
		sct := append([]byte{0}, make([]byte, 32)...)
		sct[1] = i
		sct = append(sct, make([]byte, 20)...)
		list = append(list, byte(len(sct)>>8), byte(len(sct)))
		list = append(list, sct...)
	}
	list = append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
	sctExt, _ := asn1.Marshal(list)
	lt.ExtraExtensions = append(lt.ExtraExtensions, pkix.Extension{Id: oidSCTList, Value: sctExt})
	leafDER, err := x509.CreateCertificate(rand.Reader, lt, ca, &lk.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	rk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rt := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "OCSP responder"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}}
	rDER, _ := x509.CreateCertificate(rand.Reader, rt, ca, &rk.PublicKey, caKey)
	responder, _ := x509.ParseCertificate(rDER)
	return &pki{ca: ca, leaf: leaf, responder: responder, caKey: caKey, respKey: rk}
}

// ocspResponse builds and signs a basic OCSP response.
func (p *pki) ocspResponse(t *testing.T, status int, delegated bool, nextUpdate time.Time) []byte {
	kh, _ := issuerKeyHash(p.ca)
	nh := sha256.Sum256(nil)
	_ = nh
	n1 := sha1Sum(p.ca.RawSubject)
	id := certID{HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA1, Parameters: asn1.NullRawValue}, IssuerNameHash: n1, IssuerKeyHash: kh, SerialNumber: p.leaf.SerialNumber}
	var st asn1.RawValue
	switch status {
	case 0:
		st = asn1.RawValue{Class: 2, Tag: 0}
	case 1:
		inner, _ := asn1.MarshalWithParams(time.Now().Add(-time.Hour).UTC(), "generalized")
		reason, _ := asn1.Marshal(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: []byte{0x0a, 0x01, 0x01}})
		st = asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: append(inner, reason...)}
	default:
		st = asn1.RawValue{Class: 2, Tag: 2}
	}
	type single struct {
		Cert       certID
		Status     asn1.RawValue
		ThisUpdate time.Time `asn1:"generalized"`
		NextUpdate time.Time `asn1:"generalized,explicit,tag:0,optional"`
	}
	khOctets, _ := asn1.Marshal(kh)
	tbs, err := asn1.Marshal(struct {
		ResponderID asn1.RawValue
		ProducedAt  time.Time `asn1:"generalized"`
		Responses   []single
	}{asn1.RawValue{Class: 2, Tag: 2, IsCompound: true, Bytes: khOctets}, time.Now().UTC().Truncate(time.Second),
		[]single{{id, st, time.Now().Add(-time.Minute).UTC().Truncate(time.Second), nextUpdate.UTC().Truncate(time.Second)}}})
	if err != nil {
		t.Fatal(err)
	}
	key, certs := p.caKey, []asn1.RawValue(nil)
	if delegated {
		key = p.respKey
		certs = []asn1.RawValue{{FullBytes: p.responder.Raw}}
	}
	h := sha256.Sum256(tbs)
	sig, _ := key.Sign(rand.Reader, h[:], crypto.SHA256)
	basic, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		SigAlg    pkix.AlgorithmIdentifier
		Signature asn1.BitString
		Certs     []asn1.RawValue `asn1:"explicit,tag:0,optional"`
	}{asn1.RawValue{FullBytes: tbs}, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}, asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}, certs})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := asn1.Marshal(struct {
		Status   asn1.Enumerated
		Response struct {
			Type     asn1.ObjectIdentifier
			Response []byte
		} `asn1:"explicit,tag:0"`
	}{0, struct {
		Type     asn1.ObjectIdentifier
		Response []byte
	}{oidOCSPBasic, basic}})
	return out
}

func TestOCSPAndCRL(t *testing.T) {
	var p *pki
	var ocspBody []byte
	var crlDER []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ocsp":
			req, _ := io.ReadAll(r.Body)
			want, _ := Request(p.leaf, p.ca)
			if string(req) != string(want) || r.Header.Get("Content-Type") != "application/ocsp-request" {
				w.WriteHeader(400)
				return
			}
			w.Write(ocspBody)
		case "/crl":
			w.Write(crlDER)
		}
	}))
	defer srv.Close()
	p = newPKI(t, srv.URL, true)
	now := time.Now()
	ctx := context.Background()
	c := srv.Client()

	for _, tc := range []struct {
		status    int
		delegated bool
		want      string
	}{{0, false, "good"}, {1, true, "revoked"}, {2, false, "unknown"}} {
		ocspBody = p.ocspResponse(t, tc.status, tc.delegated, now.Add(time.Hour))
		r := QueryOCSP(ctx, c, p.leaf, p.ca, now)
		if r.Error != "" || r.Status != tc.want || !r.SignatureValid || r.NextUpdate == nil {
			t.Fatalf("%s: %+v", tc.want, r)
		}
		if tc.delegated && r.Signer != "delegated responder" {
			t.Errorf("signer %q", r.Signer)
		}
		if tc.status == 1 && (r.RevokedAt == nil || r.Reason != "keyCompromise") {
			t.Errorf("revoked info %+v", r)
		}
	}
	// A response signed by an unrelated key does not verify.
	other := newPKI(t, srv.URL, false)
	ocspBody = (&pki{ca: p.ca, leaf: p.leaf, caKey: other.caKey}).ocspResponse(t, 0, false, now.Add(time.Hour))
	if r := QueryOCSP(ctx, c, p.leaf, p.ca, now); r.SignatureValid || r.SignatureError == "" {
		t.Errorf("forged response accepted: %+v", r)
	}
	if !HasMustStaple(p.leaf) || HasMustStaple(other.leaf) {
		t.Error("must-staple detection")
	}

	// CRL revoking the leaf, signed by the CA.
	crlDER, _ = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(-time.Minute),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(4242), RevocationTime: now.Add(-2 * time.Hour), ReasonCode: 4}}}, p.ca, p.caKey)
	cr := CheckCRL(ctx, c, p.leaf, p.ca, now)
	if cr.Error != "" || !cr.Revoked || !cr.SignatureValid || cr.Reason != "superseded" || cr.Entries != 1 || cr.NextUpdate == nil {
		t.Fatalf("crl %+v", cr)
	}
	if cr := CheckCRL(ctx, c, p.leaf, other.ca, now); cr.SignatureValid {
		t.Error("CRL verified with the wrong issuer")
	}

	ct := CT(p.leaf, [][]byte{append([]byte{0}, make([]byte, 40)...)})
	if ct.Embedded != 2 || ct.TLSExtension != 1 || len(ct.Logs) != 3 || ct.Required != 2 || ct.LifetimeDays != 90 {
		t.Errorf("ct %+v", ct)
	}
}

func TestCrtsh(t *testing.T) {
	now := time.Now().UTC()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") != "%.example.com" || r.URL.Query().Get("output") != "json" {
			w.WriteHeader(400)
			return
		}
		e := func(iss, serial string, age int) map[string]string {
			return map[string]string{"issuer_name": iss, "serial_number": serial, "not_before": now.AddDate(0, 0, -age).Format("2006-01-02T15:04:05")}
		}
		json.NewEncoder(w).Encode([]map[string]string{e("C=US, O=Let's Encrypt, CN=R11", "01", 5), e("C=US, O=Let's Encrypt, CN=R11", "01", 5),
			e("C=US, O=Let's Encrypt, CN=R11", "02", 30), e("C=GB, O=Sectigo Limited, CN=Sectigo RSA DV", "03", 10), e("C=US, O=Old CA", "04", 400)})
	}))
	defer srv.Close()
	old := CrtshBase
	CrtshBase = srv.URL + "/"
	defer func() { CrtshBase = old }()
	s := SearchCrtsh(context.Background(), srv.Client(), "example.com", 90, now)
	if s.Error != "" || s.Total != 3 || len(s.Issuers) != 2 || s.Issuers[0].Count != 2 {
		t.Fatalf("%+v", s)
	}
}
