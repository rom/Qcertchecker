package certfile

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/rom/qcertchecker/internal/certinfo"
	"github.com/rom/qcertchecker/internal/model"
)

var now = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func selfSigned(t *testing.T, key any, pub any, tmpl *x509.Certificate) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func leafTemplate(days int) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: new(big.Int).Lsh(big.NewInt(1), 100),
		Subject:      pkix.Name{CommonName: "www.example.com"},
		DNSNames:     []string{"www.example.com", "*.example.com"},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(time.Duration(days) * 24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
}

func opts() certinfo.Options { return certinfo.Options{Now: now} }

func hasFinding(ci model.CertInfo, sub string) bool {
	for _, f := range ci.Findings {
		if strings.Contains(f.Title, sub) {
			return true
		}
	}
	return false
}

func TestRSAAndECPEMBundle(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 1024)
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	a := selfSigned(t, rk, &rk.PublicKey, leafTemplate(10))
	b := selfSigned(t, ek, &ek.PublicKey, leafTemplate(200))
	data := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})...)
	fr := Analyze("bundle.pem", data, opts())
	if fr.Format != "PEM" || len(fr.Items) != 2 {
		t.Fatalf("got %+v", fr)
	}
	r, e := fr.Items[0], fr.Items[1]
	if r.KeyAlgorithm != "RSA" || r.KeyBits != 1024 || r.KeyQuantum != model.QuantumVulnerable {
		t.Errorf("rsa: %+v", r)
	}
	if !hasFinding(r, "Weak RSA key") || !hasFinding(r, "expires within 30 days") || !hasFinding(r, "Self-signed") {
		t.Errorf("rsa findings: %+v", r.Findings)
	}
	if e.KeyAlgorithm != "ECDSA" || e.Curve != "P-384" || e.SecurityBits != 192 || e.SignatureHash != "SHA-384" {
		t.Errorf("ec: %+v", e)
	}
	if !hasFinding(e, "Wildcard") || e.PEM == "" || e.FingerprintSHA256 == "" {
		t.Errorf("ec details: %+v", e)
	}
}

func TestDERAndExpired(t *testing.T) {
	_, pk, _ := ed25519.GenerateKey(rand.Reader)
	tm := leafTemplate(-5)
	der := selfSigned(t, pk, pk.Public(), tm)
	fr := Analyze("cert.der", der, opts())
	if fr.Format != "DER" || len(fr.Items) != 1 {
		t.Fatalf("%+v", fr)
	}
	if fr.Items[0].KeyAlgorithm != "Ed25519" || !hasFinding(fr.Items[0], "expired") {
		t.Errorf("%+v", fr.Items[0])
	}
	if model.WorstSeverity(fr.Items[0].Findings) != model.SevCritical {
		t.Error("expired should be critical")
	}
}

// buildPQCert assembles a certificate whose key and signature use ML-DSA-65
// OIDs (with a dummy signature), as Go cannot sign ML-DSA.
func buildPQCert(t *testing.T) []byte {
	oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	type alg struct{ Algorithm asn1.ObjectIdentifier }
	type spki struct {
		Alg alg
		Key asn1.BitString
	}
	type validity struct{ NotBefore, NotAfter time.Time }
	name, _ := asn1.Marshal(pkix.Name{CommonName: "pq.example"}.ToRDNSequence())
	type tbsT struct {
		Version  int `asn1:"explicit,tag:0"`
		Serial   *big.Int
		SigAlg   alg
		Issuer   asn1.RawValue
		Validity validity
		Subject  asn1.RawValue
		SPKI     spki
	}
	tbs := tbsT{2, big.NewInt(123456789), alg{oid}, asn1.RawValue{FullBytes: name},
		validity{now.Add(-time.Hour).Truncate(time.Second), now.Add(90 * 24 * time.Hour).Truncate(time.Second)},
		asn1.RawValue{FullBytes: name}, spki{alg{oid}, asn1.BitString{Bytes: make([]byte, 1952), BitLength: 1952 * 8}}}
	der, err := asn1.Marshal(struct {
		TBS tbsT
		Alg alg
		Sig asn1.BitString
	}{tbs, alg{oid}, asn1.BitString{Bytes: make([]byte, 3309), BitLength: 3309 * 8}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestMLDSACertificate(t *testing.T) {
	fr := Analyze("pq.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: buildPQCert(t)}), opts())
	if len(fr.Items) != 1 {
		t.Fatalf("%+v", fr)
	}
	ci := fr.Items[0]
	if ci.KeyAlgorithm != "ML-DSA-65" || ci.KeyQuantum != model.QuantumSafe || ci.SigQuantum != model.QuantumSafe || ci.KeyFamily != "PQC" {
		t.Errorf("pq cert: %+v", ci)
	}
	if ci.CommonName != "pq.example" || ci.SecurityBits != 192 {
		t.Errorf("pq cert details: %+v", ci)
	}
}

func TestCSRAndKeys(t *testing.T) {
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}, DNSNames: []string{"x.example"}}, ek)
	p8, _ := x509.MarshalPKCS8PrivateKey(ek)
	pub, _ := x509.MarshalPKIXPublicKey(&ek.PublicKey)
	var data []byte
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})...)
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})...)
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})...)
	fr := Analyze("mixed.pem", data, opts())
	if len(fr.Items) != 3 {
		t.Fatalf("%+v", fr)
	}
	kinds := []string{fr.Items[0].Kind, fr.Items[1].Kind, fr.Items[2].Kind}
	if strings.Join(kinds, ",") != "x509-csr,private-key,public-key" {
		t.Errorf("kinds %v", kinds)
	}
	if !hasFinding(fr.Items[1], "Unencrypted private key") {
		t.Errorf("private key finding missing: %+v", fr.Items[1].Findings)
	}
	if fr.Items[0].SPKISHA256 != fr.Items[2].SPKISHA256 {
		t.Error("CSR and public key SPKI hashes differ")
	}
}

func sshString(b []byte, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func TestSSHKeysAndCert(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	key := sshString(nil, []byte("ssh-ed25519"))
	key = sshString(key, pub)

	// Build an ssh-ed25519 host certificate with no principals, expired.
	cert := sshString(nil, []byte("ssh-ed25519-cert-v01@openssh.com"))
	cert = sshString(cert, make([]byte, 32)) // nonce
	cert = sshString(cert, pub)
	cert = binary.BigEndian.AppendUint64(cert, 42)
	cert = binary.BigEndian.AppendUint32(cert, 2)
	cert = sshString(cert, []byte("host-key-id"))
	cert = sshString(cert, nil) // principals
	cert = binary.BigEndian.AppendUint64(cert, uint64(now.Add(-48*time.Hour).Unix()))
	cert = binary.BigEndian.AppendUint64(cert, uint64(now.Add(-24*time.Hour).Unix()))
	cert = sshString(cert, nil)
	cert = sshString(cert, sshString(sshString(nil, []byte("permit-pty")), nil))
	cert = sshString(cert, nil)
	cert = sshString(cert, key) // CA key
	cert = sshString(cert, sshString(sshString(nil, []byte("ssh-ed25519")), make([]byte, 64)))

	text := "# comment\n" +
		"from=\"10.0.0.0/8\" ssh-ed25519 " + base64.StdEncoding.EncodeToString(key) + " alice@laptop\n" +
		"ssh-ed25519-cert-v01@openssh.com " + base64.StdEncoding.EncodeToString(cert) + " host\n"
	fr := Analyze("authorized_keys", []byte(text), opts())
	if len(fr.Items) != 2 || len(fr.Errors) != 0 {
		t.Fatalf("%+v", fr)
	}
	k, c := fr.Items[0], fr.Items[1]
	if k.Kind != "ssh-public-key" || k.KeyAlgorithm != "Ed25519" || !strings.Contains(k.Comment, "alice@laptop") {
		t.Errorf("key %+v", k)
	}
	if c.Kind != "ssh-certificate" || c.SSHCertType != "host" || c.SSHKeyID != "host-key-id" || c.Serial != "42" {
		t.Errorf("cert %+v", c)
	}
	if !hasFinding(c, "expired") || !hasFinding(c, "no principals") || len(c.SSHExtensions) != 1 {
		t.Errorf("cert findings %+v ext %v", c.Findings, c.SSHExtensions)
	}
}

func TestPKCS7AndJunk(t *testing.T) {
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := selfSigned(t, ek, &ek.PublicKey, leafTemplate(100))
	type ci struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}
	sdBody, _ := asn1.Marshal(struct {
		Version int
		Digests asn1.RawValue
		Content ci
		Certs   asn1.RawValue `asn1:"tag:0"`
		Signers asn1.RawValue
	}{1, asn1.RawValue{Tag: 17, Class: 0, IsCompound: true}, ci{ContentType: oidData},
		asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: c}, asn1.RawValue{Tag: 17, IsCompound: true}})
	p7, err := asn1.Marshal(struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}{oidSignedData, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: sdBody}})
	if err != nil {
		t.Fatal(err)
	}
	fr := Analyze("chain.p7b", p7, opts())
	if len(fr.Items) != 1 || fr.Items[0].Kind != "x509-certificate" {
		t.Fatalf("p7b: %+v", fr)
	}
	fr = Analyze("junk.bin", []byte{0x01, 0x02, 0x03, 0xff}, opts())
	if len(fr.Errors) == 0 {
		t.Error("junk should error")
	}
	fr = Analyze("empty.txt", nil, opts())
	if len(fr.Errors) == 0 {
		t.Error("empty should error")
	}
}

func TestBundleChainChecks(t *testing.T) {
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTm := &x509.Certificate{SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "Bundle Root"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(1000 * time.Hour)}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTm, rootTm, &rootKey.PublicKey, rootKey)
	root, _ := x509.ParseCertificate(rootDER)
	// Intermediate without CA:TRUE (a common misissuance in private PKIs).
	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interTm := &x509.Certificate{SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "Broken Intermediate"}, BasicConstraintsValid: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(1000 * time.Hour)}
	interDER, _ := x509.CreateCertificate(rand.Reader, interTm, root, &interKey.PublicKey, rootKey)
	inter, _ := x509.ParseCertificate(interDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTemplate(200), inter, &leafKey.PublicKey, interKey)
	// Intermediate first, then the leaf: wrong order.
	data := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})...)
	fr := Analyze("fullchain.pem", data, opts())
	var leaf model.CertInfo
	for _, it := range fr.Items {
		if it.CommonName == "www.example.com" {
			leaf = it
		}
	}
	for _, want := range []string{"Chain order incorrect", "Intermediate is not a CA certificate", "Bundle does not validate"} {
		if !hasFinding(leaf, want) {
			t.Errorf("missing %q: %+v", want, leaf.Findings)
		}
	}
}
