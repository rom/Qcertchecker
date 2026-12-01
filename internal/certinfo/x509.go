// Package certinfo analyses X.509 certificates, CSRs, CRLs, public/private
// keys and SSH keys/certificates into model.CertInfo records, including a
// post-quantum classification of every key and signature algorithm and a
// list of findings.
package certinfo

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// Options tunes certificate analysis.
type Options struct {
	// Now is the reference time (defaults to time.Now()).
	Now time.Time
	// Hostname, when set, is checked against the leaf's names.
	Hostname string
	// ServedLeaf marks a certificate as a TLS server's leaf; enables
	// server-certificate specific checks (validity length, EKU, SANs).
	ServedLeaf bool
	// IncludePEM embeds the PEM encoding in the result.
	IncludePEM bool
	// ExpiryWarnDays is the soft limit: certificates expiring within this
	// many days get a medium "expiry" finding (default 30).
	ExpiryWarnDays int
	// ExpiryCritDays is the hard limit: certificates expiring within this
	// many days get a high finding (default 7). Expired is always critical.
	ExpiryCritDays int
	// FetchAIA lets bundle analysis download missing intermediates.
	FetchAIA bool
}

// Default expiry limits.
const (
	DefaultExpiryWarnDays = 30
	DefaultExpiryCritDays = 7
)

func (o Options) expiryLimits() (warn, crit int) {
	warn, crit = o.ExpiryWarnDays, o.ExpiryCritDays
	if warn <= 0 {
		warn = DefaultExpiryWarnDays
	}
	if crit <= 0 {
		crit = DefaultExpiryCritDays
	}
	if crit > warn {
		crit = warn
	}
	return
}

// ExpiryFindings is the separate certificate-expiry check: expired
// (critical), not yet valid (high), within the hard limit (high), within the
// soft limit (medium), otherwise an "ok" line stating the remaining days.
// what names the object ("Certificate", "SSH certificate", "CRL").
func ExpiryFindings(what string, notBefore, notAfter *time.Time, opts Options) []model.Finding {
	if notAfter == nil {
		return nil
	}
	now := opts.now()
	warn, crit := opts.expiryLimits()
	days := int(notAfter.Sub(now).Hours() / 24)
	f := func(sev model.Severity, title, detail string) []model.Finding {
		return []model.Finding{{Severity: sev, Category: "expiry", Title: title, Detail: detail}}
	}
	date := notAfter.UTC().Format("2006-01-02")
	switch {
	case now.After(*notAfter):
		return f(model.SevCritical, what+" expired", fmt.Sprintf("Expired on %s (%d days ago).", date, int(now.Sub(*notAfter).Hours()/24)))
	case notBefore != nil && now.Before(*notBefore):
		return f(model.SevHigh, what+" not yet valid", "Valid from "+notBefore.UTC().Format(time.RFC3339)+".")
	case days < crit:
		return f(model.SevHigh, fmt.Sprintf("%s expires within %d days (hard limit)", what, crit), fmt.Sprintf("%d days left, expires %s.", days, date))
	case days < warn:
		return f(model.SevMedium, fmt.Sprintf("%s expires within %d days (soft limit)", what, warn), fmt.Sprintf("%d days left, expires %s.", days, date))
	}
	return f(model.SevOK, fmt.Sprintf("%s valid for %d more days", what, days), "Expires "+date+".")
}

func (o Options) now() time.Time {
	if o.Now.IsZero() {
		return time.Now()
	}
	return o.Now
}

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type subjectPublicKeyInfo struct {
	Algorithm algorithmIdentifier
	PublicKey asn1.BitString
}

type signedOuter struct {
	TBS       asn1.RawValue
	Algorithm algorithmIdentifier
	Signature asn1.BitString
}

// Fingerprint formats a digest as colon-separated upper-case hex.
func Fingerprint(sum []byte) string {
	h := strings.ToUpper(hex.EncodeToString(sum))
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// AnalyzeCertificate analyses a parsed X.509 certificate.
func AnalyzeCertificate(c *x509.Certificate, opts Options) model.CertInfo {
	ci := model.CertInfo{Kind: "x509-certificate", ChainIndex: -1}
	ci.Subject = c.Subject.String()
	ci.Issuer = c.Issuer.String()
	ci.CommonName = c.Subject.CommonName
	ci.Version = c.Version
	if c.SerialNumber != nil {
		ci.Serial = serialHex(c.SerialNumber)
	}
	ci.SANs = sanList(c)
	ci.IsCA = c.IsCA
	if c.BasicConstraintsValid && c.IsCA && (c.MaxPathLen > 0 || c.MaxPathLenZero) {
		pl := c.MaxPathLen
		ci.PathLen = &pl
	}
	ci.SelfSigned = isSelfSigned(c)
	ci.KeyUsage = keyUsageNames(c.KeyUsage)
	ci.ExtKeyUsage = extKeyUsageNames(c)
	ci.OCSPServers = c.OCSPServer
	ci.CRLPoints = c.CRLDistributionPoints
	ci.IssuerURLs = c.IssuingCertificateURL
	for _, p := range c.PolicyIdentifiers {
		s := p.String()
		if n, ok := policyNames[s]; ok {
			s += " (" + n + ")"
		}
		ci.Policies = append(ci.Policies, s)
	}
	var altSPKI []byte
	for _, e := range c.Extensions {
		id := e.Id.String()
		name := id
		if n, ok := extNames[id]; ok {
			name = n
		}
		if e.Critical {
			name += " [critical]"
		}
		ci.Extensions = append(ci.Extensions, name)
		switch id {
		case "1.3.6.1.5.5.7.1.24":
			ci.MustStaple = mustStaple(e.Value)
		case "1.3.6.1.4.1.11129.2.4.2":
			ci.SCTCount = countSCTs(e.Value)
		case "2.5.29.74":
			altSPKI = e.Value
		}
	}
	nb, na := c.NotBefore.UTC(), c.NotAfter.UTC()
	ci.NotBefore, ci.NotAfter = &nb, &na
	days := int(na.Sub(opts.now()).Hours() / 24)
	if na.Before(opts.now()) && days == 0 {
		days = -1
	}
	ci.DaysLeft = &days
	ci.ValidityDays = int(na.Sub(nb).Hours()/24 + 0.5)

	s256 := sha256.Sum256(c.Raw)
	s1 := sha1.Sum(c.Raw)
	ci.FingerprintSHA256 = Fingerprint(s256[:])
	ci.FingerprintSHA1 = Fingerprint(s1[:])

	analyzeSPKI(&ci, c.RawSubjectPublicKeyInfo, c.PublicKey)
	analyzeSignature(&ci, c.Raw, c.SignatureAlgorithm)

	if len(altSPKI) > 0 {
		var alt subjectPublicKeyInfo
		if _, err := asn1.Unmarshal(altSPKI, &alt); err == nil {
			if a, ok := lookupAlg(keyOIDs, alt.Algorithm.Algorithm); ok && a.Quantum == qs {
				ci.KeyAlgorithm += " + " + a.Name + " (alt key)"
				ci.KeyQuantum = model.QuantumHybrid
				ci.SigQuantum = model.QuantumHybrid
				ci.KeyFamily = "Composite"
			}
		}
	}

	if opts.IncludePEM {
		ci.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	ci.Findings = certFindings(c, &ci, opts)
	model.SortFindings(ci.Findings)
	return ci
}

func serialHex(n *big.Int) string {
	b := n.Bytes()
	if len(b) == 0 {
		return "00"
	}
	return Fingerprint(b)
}

func sanList(c *x509.Certificate) []string {
	var out []string
	for _, d := range c.DNSNames {
		out = append(out, "DNS:"+d)
	}
	for _, ip := range c.IPAddresses {
		out = append(out, "IP:"+ip.String())
	}
	for _, e := range c.EmailAddresses {
		out = append(out, "email:"+e)
	}
	for _, u := range c.URIs {
		out = append(out, "URI:"+u.String())
	}
	return out
}

func isSelfSigned(c *x509.Certificate) bool {
	if !bytesEqual(c.RawSubject, c.RawIssuer) {
		return false
	}
	if c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil {
		return true
	}
	// Unknown (e.g. PQ) algorithms cannot be verified; fall back to names
	// and key identifiers.
	if len(c.AuthorityKeyId) == 0 || bytesEqual(c.AuthorityKeyId, c.SubjectKeyId) {
		return c.SignatureAlgorithm == x509.UnknownSignatureAlgorithm || c.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm
	}
	return false
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func keyUsageNames(ku x509.KeyUsage) []string {
	names := []string{"digitalSignature", "contentCommitment", "keyEncipherment", "dataEncipherment",
		"keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"}
	var out []string
	for i, n := range names {
		if ku&(1<<uint(i)) != 0 {
			out = append(out, n)
		}
	}
	return out
}

var ekuByConst = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny:                            "any",
	x509.ExtKeyUsageServerAuth:                     "serverAuth",
	x509.ExtKeyUsageClientAuth:                     "clientAuth",
	x509.ExtKeyUsageCodeSigning:                    "codeSigning",
	x509.ExtKeyUsageEmailProtection:                "emailProtection",
	x509.ExtKeyUsageIPSECEndSystem:                 "ipsecEndSystem",
	x509.ExtKeyUsageIPSECTunnel:                    "ipsecTunnel",
	x509.ExtKeyUsageIPSECUser:                      "ipsecUser",
	x509.ExtKeyUsageTimeStamping:                   "timeStamping",
	x509.ExtKeyUsageOCSPSigning:                    "OCSPSigning",
	x509.ExtKeyUsageMicrosoftServerGatedCrypto:     "msSGC",
	x509.ExtKeyUsageNetscapeServerGatedCrypto:      "nsSGC",
	x509.ExtKeyUsageMicrosoftCommercialCodeSigning: "msCommercialCodeSigning",
	x509.ExtKeyUsageMicrosoftKernelCodeSigning:     "msKernelCodeSigning",
}

func extKeyUsageNames(c *x509.Certificate) []string {
	var out []string
	for _, u := range c.ExtKeyUsage {
		if n, ok := ekuByConst[u]; ok {
			out = append(out, n)
		}
	}
	for _, o := range c.UnknownExtKeyUsage {
		if n, ok := ekuNames[o.String()]; ok {
			out = append(out, n)
		} else {
			out = append(out, o.String())
		}
	}
	return out
}

func mustStaple(v []byte) bool {
	var feats []int
	if _, err := asn1.Unmarshal(v, &feats); err != nil {
		return false
	}
	for _, f := range feats {
		if f == 5 { // status_request
			return true
		}
	}
	return false
}

func countSCTs(v []byte) int {
	var octets []byte
	if _, err := asn1.Unmarshal(v, &octets); err != nil || len(octets) < 2 {
		return 0
	}
	list := octets[2:]
	n := 0
	for len(list) >= 2 {
		l := int(list[0])<<8 | int(list[1])
		if 2+l > len(list) {
			break
		}
		list = list[2+l:]
		n++
	}
	return n
}

// analyzeSPKI fills in key fields from a DER SubjectPublicKeyInfo and (when
// Go could parse it) the decoded public key.
func analyzeSPKI(ci *model.CertInfo, raw []byte, pub any) {
	if len(raw) > 0 {
		sum := sha256.Sum256(raw)
		ci.SPKISHA256 = base64.StdEncoding.EncodeToString(sum[:])
	}
	var spki subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(raw, &spki); err == nil {
		ci.KeyOID = spki.Algorithm.Algorithm.String()
		if a, ok := lookupAlg(keyOIDs, spki.Algorithm.Algorithm); ok {
			ci.KeyAlgorithm, ci.KeyFamily, ci.KeyQuantum, ci.SecurityBits = a.Name, a.Family, a.Quantum, a.Security
		} else {
			ci.KeyAlgorithm, ci.KeyFamily = "unknown ("+ci.KeyOID+")", "Unknown"
		}
		if ci.KeyFamily == "EC" && len(spki.Algorithm.Parameters.FullBytes) > 0 {
			var curve asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &curve); err == nil {
				if cv, ok := curveOIDs[curve.String()]; ok {
					ci.Curve, ci.KeyBits = cv.Name, cv.Bits
				} else {
					ci.Curve = curve.String()
				}
			} else {
				ci.Curve = "explicit parameters"
			}
		}
		if ci.KeyBits == 0 && (ci.KeyFamily == "PQC" || ci.KeyFamily == "Composite" || ci.KeyFamily == "Unknown") {
			// Report the encoded public key size for algorithms without a
			// conventional "key size".
			ci.KeyBits = len(spki.PublicKey.Bytes) * 8
		}
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		ci.KeyBits = k.N.BitLen()
		ci.RSAExponent = k.E
		ci.SecurityBits = rsaSecurity(ci.KeyBits)
	case *ecdsa.PublicKey:
		ci.KeyBits = k.Curve.Params().BitSize
		if ci.Curve == "" {
			ci.Curve = k.Curve.Params().Name
		}
		ci.SecurityBits = ci.KeyBits / 2
	case ed25519.PublicKey:
		ci.KeyBits = 256
		ci.SecurityBits = 128
	default:
		if ci.KeyFamily == "DSA" {
			if p := dsaBits(raw); p > 0 {
				ci.KeyBits = p
				ci.SecurityBits = rsaSecurity(p)
			}
		}
		if ci.KeyFamily == "EC" && ci.SecurityBits == 0 && ci.KeyBits > 0 {
			ci.SecurityBits = ci.KeyBits / 2
		}
	}
}

func dsaBits(raw []byte) int {
	var spki subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(raw, &spki); err != nil {
		return 0
	}
	var params struct{ P, Q, G *big.Int }
	if _, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &params); err != nil || params.P == nil {
		return 0
	}
	return params.P.BitLen()
}

// rsaSecurity estimates the classical security strength of an RSA/DSA/DH
// modulus (NIST SP 800-57).
func rsaSecurity(bits int) int {
	switch {
	case bits >= 15360:
		return 256
	case bits >= 7680:
		return 192
	case bits >= 3072:
		return 128
	case bits >= 2048:
		return 112
	case bits >= 1024:
		return 80
	case bits >= 768:
		return 64
	case bits > 0:
		return 40
	}
	return 0
}

func analyzeSignature(ci *model.CertInfo, raw []byte, goAlg x509.SignatureAlgorithm) {
	var outer signedOuter
	if _, err := asn1.Unmarshal(raw, &outer); err == nil {
		ci.SignatureOID = outer.Algorithm.Algorithm.String()
		if a, ok := lookupAlg(sigOIDs, outer.Algorithm.Algorithm); ok {
			ci.SignatureAlgorithm, ci.SignatureHash, ci.SigQuantum = a.Name, a.Hash, a.Quantum
		} else {
			ci.SignatureAlgorithm = "unknown (" + ci.SignatureOID + ")"
		}
	}
	if goAlg != x509.UnknownSignatureAlgorithm {
		ci.SignatureAlgorithm = goAlg.String()
		switch goAlg {
		case x509.SHA256WithRSAPSS:
			ci.SignatureHash = "SHA-256"
		case x509.SHA384WithRSAPSS:
			ci.SignatureHash = "SHA-384"
		case x509.SHA512WithRSAPSS:
			ci.SignatureHash = "SHA-512"
		}
	}
}

// certFindings evaluates a certificate.
func certFindings(c *x509.Certificate, ci *model.CertInfo, opts Options) []model.Finding {
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "certificate", Title: title, Detail: detail})
	}
	isRoot := ci.SelfSigned && ci.IsCA

	nb0, na0 := c.NotBefore, c.NotAfter
	f = append(f, ExpiryFindings("Certificate", &nb0, &na0, opts)...)

	f = append(f, keyFindings(ci)...)

	// Signature hash.
	if !isRoot { // a root's self-signature is not relied upon
		switch ci.SignatureHash {
		case "MD2", "MD4", "MD5":
			add(model.SevCritical, "Signed with "+ci.SignatureHash, "Collision attacks allow forging certificates signed with "+ci.SignatureHash+".")
		case "SHA-1":
			add(model.SevHigh, "Signed with SHA-1", "SHA-1 is collision-broken (SHAttered); browsers reject SHA-1 signed certificates.")
		}
	}
	switch ci.SigQuantum {
	case model.QuantumSafe:
		add(model.SevOK, "Post-quantum signature ("+ci.SignatureAlgorithm+")", "Signature is resistant to quantum attacks.")
	case model.QuantumHybrid:
		add(model.SevOK, "Hybrid/composite post-quantum signature", ci.SignatureAlgorithm)
	}

	if c.Version < 3 {
		add(model.SevLow, fmt.Sprintf("X.509 version %d certificate", c.Version), "v1/v2 certificates carry no extensions (no basicConstraints, SANs or key usage).")
	}
	if c.SerialNumber != nil && c.SerialNumber.Sign() <= 0 {
		add(model.SevLow, "Non-positive serial number", "RFC 5280 requires a positive serial number.")
	}
	if c.SerialNumber != nil && !isRoot && c.SerialNumber.BitLen() < 64 && !ci.SelfSigned {
		add(model.SevLow, "Low-entropy serial number", fmt.Sprintf("Serial has %d bits; CA/B Forum requires at least 64 bits of CSPRNG output.", c.SerialNumber.BitLen()))
	}

	if ci.SelfSigned && (!c.IsCA || opts.ServedLeaf) {
		f = append(f, model.Finding{Severity: model.SevMedium, Category: "trust", Title: "Self-signed certificate", Detail: "Not issued by a CA; clients cannot validate it without pinning or manual trust."})
	} else if isRoot {
		add(model.SevInfo, "Self-signed CA (root) certificate", "")
	}

	if !c.IsCA {
		if len(c.DNSNames) == 0 && len(c.IPAddresses) == 0 && len(c.EmailAddresses) == 0 && len(c.URIs) == 0 {
			sev := model.SevLow
			if opts.ServedLeaf {
				sev = model.SevMedium
			}
			add(sev, "No subjectAltName", "Modern clients ignore the CN and match only subjectAltName entries.")
		}
		var wild []string
		for _, d := range c.DNSNames {
			if strings.Contains(d, "*") {
				wild = append(wild, d)
			}
		}
		if len(wild) > 0 {
			add(model.SevLow, "Wildcard certificate", "Covers "+strings.Join(wild, ", ")+". The private key is typically shared by many servers, so one compromise exposes every matching host; a wildcard also enables cross-service attacks (e.g. ALPACA). Prefer per-host certificates where practical.")
			for _, d := range wild {
				if !strings.HasPrefix(d, "*.") || strings.Count(d, "*") > 1 || strings.Count(d, ".") < 2 {
					add(model.SevMedium, "Malformed or overly broad wildcard "+d, "Wildcards must be the whole left-most label and cover at least a registrable domain (e.g. *.example.com).")
				}
			}
		}
		if opts.ServedLeaf {
			if ci.ValidityDays > 398 {
				add(model.SevLow, fmt.Sprintf("Long validity period (%d days)", ci.ValidityDays), "Publicly-trusted TLS certificates are limited to 398 days (shrinking to 47 days by 2029).")
			}
			if len(c.ExtKeyUsage) > 0 && !hasEKU(c, x509.ExtKeyUsageServerAuth) && !hasEKU(c, x509.ExtKeyUsageAny) {
				add(model.SevMedium, "Missing serverAuth extended key usage", "Clients enforcing EKU will reject this certificate for TLS servers.")
			}
			if len(c.OCSPServer) == 0 && len(c.CRLDistributionPoints) == 0 && !ci.SelfSigned {
				add(model.SevLow, "No revocation information", "Neither OCSP nor CRL distribution points are present.")
			}
		}
	} else if !c.BasicConstraintsValid {
		add(model.SevMedium, "CA without basicConstraints", "")
	}
	if c.IsCA && c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageCertSign == 0 {
		add(model.SevLow, "CA certificate without keyCertSign usage", "")
	}

	if opts.Hostname != "" {
		if err := c.VerifyHostname(opts.Hostname); err != nil {
			f = append(f, model.Finding{Severity: model.SevHigh, Category: "trust", Title: "Hostname mismatch", Detail: fmt.Sprintf("Certificate is not valid for %q: names are %s.", opts.Hostname, strings.Join(ci.SANs, ", "))})
		}
	}
	return f
}

func hasEKU(c *x509.Certificate, u x509.ExtKeyUsage) bool {
	for _, e := range c.ExtKeyUsage {
		if e == u {
			return true
		}
	}
	return false
}

// keyFindings evaluates the public key fields of ci.
func keyFindings(ci *model.CertInfo) []model.Finding {
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "key", Title: title, Detail: detail})
	}
	switch ci.KeyFamily {
	case "RSA":
		switch {
		case ci.KeyBits > 0 && ci.KeyBits < 1024:
			add(model.SevCritical, fmt.Sprintf("RSA key too small (%d bits)", ci.KeyBits), "Keys below 1024 bits are factorable today.")
		case ci.KeyBits > 0 && ci.KeyBits < 2048:
			add(model.SevHigh, fmt.Sprintf("Weak RSA key (%d bits)", ci.KeyBits), "NIST disallows RSA below 2048 bits since 2013.")
		case ci.KeyBits >= 2048 && ci.KeyBits < 3072:
			add(model.SevInfo, fmt.Sprintf("RSA %d-bit key (112-bit security)", ci.KeyBits), "Acceptable until 2030 per NIST SP 800-57; prefer 3072+ bits or ECC for new keys.")
		}
		if ci.RSAExponent > 0 && ci.RSAExponent < 65537 {
			add(model.SevLow, fmt.Sprintf("Small RSA public exponent (%d)", ci.RSAExponent), "Small exponents amplify padding/implementation flaws; 65537 is the norm.")
		}
	case "DSA":
		add(model.SevHigh, "DSA key", "DSA is deprecated (FIPS 186-5) and unsupported by modern TLS/SSH clients.")
	case "EC":
		if ci.KeyBits > 0 && ci.KeyBits < 224 {
			add(model.SevHigh, fmt.Sprintf("Weak elliptic curve (%s, %d bits)", ci.Curve, ci.KeyBits), "")
		}
		if ci.Curve == "explicit parameters" {
			add(model.SevMedium, "EC key with explicit curve parameters", "Explicit parameters have enabled spoofing attacks (CVE-2020-0601); use named curves.")
		}
	case "Unknown":
		add(model.SevInfo, "Unrecognised public key algorithm", ci.KeyAlgorithm)
	}
	switch ci.KeyQuantum {
	case model.QuantumVulnerable:
		add(model.SevInfo, "Quantum-vulnerable key ("+ci.KeyAlgorithm+")", "Shor's algorithm on a cryptographically relevant quantum computer would break this key; plan migration to ML-DSA / ML-KEM (or hybrids).")
	case model.QuantumSafe:
		add(model.SevOK, "Post-quantum key ("+ci.KeyAlgorithm+")", "")
		if strings.Contains(ci.KeyAlgorithm, "ML-DSA-44") || strings.Contains(ci.KeyAlgorithm, "ML-DSA-65") ||
			strings.Contains(ci.KeyAlgorithm, "ML-KEM-512") || strings.Contains(ci.KeyAlgorithm, "ML-KEM-768") ||
			strings.Contains(ci.KeyAlgorithm, "128") {
			add(model.SevInfo, "Consider the highest post-quantum security level",
				"The Cryptography Incident Review Group (statement of 30 Nov 2026) recommends choosing the highest security level an application can support (ML-DSA-87, ML-KEM-1024, SLH-DSA-256) after a new — asymptotic, not practical — quantum attack on module lattices.")
		}
		if strings.HasPrefix(ci.KeyAlgorithm, "ML-") || strings.Contains(ci.KeyAlgorithm, "Dilithium") || strings.Contains(ci.KeyAlgorithm, "Falcon") {
			add(model.SevInfo, "Pure lattice-based key without a classical or hash-based hybrid",
				"CIRG encourages hybrids that combine schemes based on different mathematical foundations (e.g. composite ML-DSA + ECDSA/EdDSA, or hash-based SLH-DSA).")
		}
	case model.QuantumHybrid:
		add(model.SevOK, "Hybrid/composite post-quantum key ("+ci.KeyAlgorithm+")", "")
	}
	return f
}

// AnalyzeRawCertificate analyses DER bytes, tolerating certificates Go
// cannot fully parse (it then reports the algorithm OIDs it can read).
func AnalyzeRawCertificate(der []byte, opts Options) (model.CertInfo, error) {
	c, err := x509.ParseCertificate(der)
	if err == nil {
		return AnalyzeCertificate(c, opts), nil
	}
	ci := model.CertInfo{Kind: "x509-certificate", ChainIndex: -1}
	var outer signedOuter
	if _, e2 := asn1.Unmarshal(der, &outer); e2 != nil {
		return ci, err
	}
	analyzeSignature(&ci, der, x509.UnknownSignatureAlgorithm)
	// Dig the SPKI out of the TBS (field 7, after optional version).
	var tbs struct {
		Version    int `asn1:"optional,explicit,default:0,tag:0"`
		Serial     *big.Int
		SigAlg     algorithmIdentifier
		Issuer     asn1.RawValue
		Validity   struct{ NotBefore, NotAfter time.Time }
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Extensions asn1.RawValue `asn1:"optional,explicit,tag:3"`
	}
	if _, e3 := asn1.Unmarshal(outer.TBS.FullBytes, &tbs); e3 == nil {
		analyzeSPKI(&ci, tbs.PublicKey.FullBytes, nil)
		var subj, iss pkix.RDNSequence
		if _, e := asn1.Unmarshal(tbs.Subject.FullBytes, &subj); e == nil {
			var n pkix.Name
			n.FillFromRDNSequence(&subj)
			ci.Subject, ci.CommonName = n.String(), n.CommonName
		}
		if _, e := asn1.Unmarshal(tbs.Issuer.FullBytes, &iss); e == nil {
			var n pkix.Name
			n.FillFromRDNSequence(&iss)
			ci.Issuer = n.String()
		}
		nb, na := tbs.Validity.NotBefore.UTC(), tbs.Validity.NotAfter.UTC()
		ci.NotBefore, ci.NotAfter = &nb, &na
		days := int(na.Sub(opts.now()).Hours() / 24)
		ci.DaysLeft = &days
		if tbs.Serial != nil {
			ci.Serial = serialHex(tbs.Serial)
		}
		ci.Version = tbs.Version + 1
	}
	s256 := sha256.Sum256(der)
	s1 := sha1.Sum(der)
	ci.FingerprintSHA256 = Fingerprint(s256[:])
	ci.FingerprintSHA1 = Fingerprint(s1[:])
	ci.Findings = append(ci.Findings, model.Finding{Severity: model.SevInfo, Category: "certificate",
		Title: "Partially parsed certificate", Detail: "Go's X.509 parser rejected it (" + err.Error() + "); algorithm details were extracted directly from the ASN.1."})
	ci.Findings = append(ci.Findings, keyFindings(&ci)...)
	ci.Findings = append(ci.Findings, ExpiryFindings("Certificate", ci.NotBefore, ci.NotAfter, opts)...)
	model.SortFindings(ci.Findings)
	if opts.IncludePEM {
		ci.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return ci, nil
}

// AnalyzeCSR analyses a PKCS#10 certificate signing request.
func AnalyzeCSR(der []byte, opts Options) (model.CertInfo, error) {
	ci := model.CertInfo{Kind: "x509-csr", ChainIndex: -1}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return ci, err
	}
	ci.Subject = csr.Subject.String()
	ci.CommonName = csr.Subject.CommonName
	for _, d := range csr.DNSNames {
		ci.SANs = append(ci.SANs, "DNS:"+d)
	}
	for _, ip := range csr.IPAddresses {
		ci.SANs = append(ci.SANs, "IP:"+ip.String())
	}
	for _, e := range csr.EmailAddresses {
		ci.SANs = append(ci.SANs, "email:"+e)
	}
	for _, u := range csr.URIs {
		ci.SANs = append(ci.SANs, "URI:"+u.String())
	}
	analyzeSPKI(&ci, csr.RawSubjectPublicKeyInfo, csr.PublicKey)
	analyzeSignature(&ci, csr.Raw, csr.SignatureAlgorithm)
	s256 := sha256.Sum256(der)
	ci.FingerprintSHA256 = Fingerprint(s256[:])
	ci.Findings = keyFindings(&ci)
	if csr.CheckSignature() != nil && csr.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		ci.Findings = append(ci.Findings, model.Finding{Severity: model.SevHigh, Category: "certificate", Title: "CSR signature does not verify"})
	}
	switch ci.SignatureHash {
	case "MD5", "MD2", "SHA-1":
		ci.Findings = append(ci.Findings, model.Finding{Severity: model.SevMedium, Category: "certificate", Title: "CSR signed with " + ci.SignatureHash})
	}
	if opts.IncludePEM {
		ci.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	}
	model.SortFindings(ci.Findings)
	return ci, nil
}

// AnalyzeCRL analyses a certificate revocation list.
func AnalyzeCRL(der []byte, opts Options) (model.CertInfo, error) {
	ci := model.CertInfo{Kind: "x509-crl", ChainIndex: -1}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return ci, err
	}
	ci.Issuer = crl.Issuer.String()
	ci.Subject = fmt.Sprintf("CRL #%v with %d revoked certificate(s)", crl.Number, len(crl.RevokedCertificateEntries))
	tu := crl.ThisUpdate.UTC()
	ci.NotBefore = &tu
	if !crl.NextUpdate.IsZero() {
		nu := crl.NextUpdate.UTC()
		ci.NotAfter = &nu
		d := int(nu.Sub(opts.now()).Hours() / 24)
		ci.DaysLeft = &d
		if opts.now().After(nu) {
			ci.Findings = append(ci.Findings, model.Finding{Severity: model.SevHigh, Category: "expiry", Title: "CRL is stale", Detail: "nextUpdate " + nu.Format(time.RFC3339) + " has passed."})
		}
	}
	analyzeSignature(&ci, der, crl.SignatureAlgorithm)
	s256 := sha256.Sum256(der)
	ci.FingerprintSHA256 = Fingerprint(s256[:])
	return ci, nil
}

// AnalyzePublicKeyDER analyses a DER SubjectPublicKeyInfo.
func AnalyzePublicKeyDER(der []byte) model.CertInfo {
	ci := model.CertInfo{Kind: "public-key", ChainIndex: -1}
	pub, _ := x509.ParsePKIXPublicKey(der)
	analyzeSPKI(&ci, der, pub)
	s256 := sha256.Sum256(der)
	ci.FingerprintSHA256 = Fingerprint(s256[:])
	ci.Findings = keyFindings(&ci)
	model.SortFindings(ci.Findings)
	return ci
}

// AnalyzePublicKey analyses a decoded Go public key.
func AnalyzePublicKey(pub any, kind string) model.CertInfo {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return model.CertInfo{Kind: kind, ChainIndex: -1, KeyAlgorithm: fmt.Sprintf("%T", pub)}
	}
	ci := AnalyzePublicKeyDER(der)
	ci.Kind = kind
	return ci
}

// md5Fingerprint is the legacy colon-hex MD5 form used by old SSH tools.
func md5Fingerprint(b []byte) string {
	s := md5.Sum(b)
	return strings.ToLower(Fingerprint(s[:]))
}
