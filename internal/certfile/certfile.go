// Package certfile identifies and analyses uploaded or local files holding
// certificates and keys: PEM bundles, DER certificates, PKCS#7/CMS bundles
// (.p7b), CSRs, CRLs, public and private keys (PKCS#1, PKCS#8, SEC1,
// OpenSSH), SSH public keys and certificates (authorized_keys, known_hosts,
// *.pub, RFC 4716) and PKCS#12 containers (identified only).
package certfile

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/rom/qcertchecker/internal/certinfo"
	"github.com/rom/qcertchecker/internal/chaincheck"
	"github.com/rom/qcertchecker/internal/model"
)

// MaxSize bounds the amount of data analysed per file.
const MaxSize = 8 << 20

// Analyze inspects one file.
func Analyze(name string, data []byte, opts certinfo.Options) model.FileResult {
	fr := model.FileResult{Name: name, Size: len(data)}
	if len(data) > MaxSize {
		fr.Errors = append(fr.Errors, fmt.Sprintf("file larger than %d bytes; not analysed", MaxSize))
		return fr
	}
	opts.IncludePEM = true
	trimmed := bytes.TrimSpace(data)
	switch {
	case len(trimmed) == 0:
		fr.Errors = append(fr.Errors, "empty file")
	case bytes.Contains(data, []byte("-----BEGIN ")):
		fr.Format = "PEM"
		analyzePEM(&fr, data, opts)
	case bytes.Contains(data, []byte("---- BEGIN SSH2 PUBLIC KEY ----")):
		fr.Format = "RFC 4716 SSH public key"
		analyzeRFC4716(&fr, string(data), opts)
	case isText(trimmed) && analyzeSSHLines(&fr, string(data), opts):
		fr.Format = "OpenSSH public keys"
	case isText(trimmed):
		// Maybe bare base64 DER.
		if der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(trimmed)), "")); err == nil && len(der) > 0 && der[0] == 0x30 {
			fr.Format = "base64 DER"
			analyzeDER(&fr, der, opts, "")
		} else {
			fr.Errors = append(fr.Errors, "no certificate, key or SSH key found in text file")
		}
	default:
		fr.Format = "DER"
		analyzeDER(&fr, data, opts, "")
	}
	for i := range fr.Items {
		if fr.Items[i].Source == "" {
			fr.Items[i].Source = name
		}
	}
	analyzeBundle(&fr, data, opts)
	return fr
}

// analyzeBundle runs the chain analysis on the X.509 certificates of a
// file: missing intermediates (optionally fetched via AIA), problems with
// intermediates, order, duplicates and whether the bundle reaches a
// trusted root. Findings are attached to the leaf item.
func analyzeBundle(fr *model.FileResult, data []byte, opts certinfo.Options) {
	var certs []*x509.Certificate
	var idx []int // item index per certificate
	for i, it := range fr.Items {
		if it.Kind != "x509-certificate" || it.PEM == "" {
			continue
		}
		b, _ := pem.Decode([]byte(it.PEM))
		if b == nil {
			continue
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			certs = append(certs, c)
			idx = append(idx, i)
		}
	}
	if len(certs) == 0 || (len(certs) == 1 && certs[0].IsCA) {
		return // a lone CA certificate is not a chain
	}
	// The leaf is the certificate that issues none of the others
	// (preferring a non-CA one); a broken intermediate may lack CA:TRUE.
	leafAt := 0
	issuesOther := func(c *x509.Certificate) bool {
		for _, o := range certs {
			if o != c && bytes.Equal(o.RawIssuer, c.RawSubject) {
				return true
			}
		}
		return false
	}
	found := false
	for i, c := range certs {
		if !issuesOther(c) && !c.IsCA {
			leafAt, found = i, true
			break
		}
	}
	if !found {
		for i, c := range certs {
			if !issuesOther(c) {
				leafAt = i
				break
			}
		}
	}
	ordered := append([]*x509.Certificate{certs[leafAt]}, append(append([]*x509.Certificate{}, certs[:leafAt]...), certs[leafAt+1:]...)...)
	an := chaincheck.Analyze(context.Background(), ordered, chaincheck.Options{Now: opts.Now, FetchAIA: opts.FetchAIA})
	leaf := &fr.Items[idx[leafAt]]
	if leafAt != 0 {
		an.Findings = append(an.Findings, model.Finding{Severity: model.SevLow, Category: "chain", Title: "Chain order incorrect",
			Detail: "The leaf certificate is not the first certificate in the file; servers usually expect leaf first, then intermediates."})
	}
	switch {
	case an.TrustedAsServed:
		an.Findings = append(an.Findings, model.Finding{Severity: model.SevOK, Category: "chain", Title: "Bundle validates to a trusted root", Detail: "System trust store."})
	case an.Trusted:
		an.Findings = append(an.Findings, model.Finding{Severity: model.SevInfo, Category: "chain", Title: "Bundle validates only with fetched intermediates"})
	default:
		an.Findings = append(an.Findings, model.Finding{Severity: model.SevInfo, Category: "chain", Title: "Bundle does not validate to a system-trusted root",
			Detail: "Expected for private PKIs; otherwise check that all intermediates are included."})
	}
	t := an.Trusted
	leaf.Trusted = &t
	leaf.Findings = append(leaf.Findings, an.Findings...)
	model.SortFindings(leaf.Findings)
	for i, f := range an.Fetched {
		mi := certinfo.AnalyzeCertificate(f, certinfo.Options{Now: opts.Now, IncludePEM: true, ExpiryWarnDays: opts.ExpiryWarnDays, ExpiryCritDays: opts.ExpiryCritDays})
		mi.Source = "missing from " + fr.Name + "; fetched from " + an.FetchedFrom[i]
		fr.Items = append(fr.Items, mi)
	}
}

func isText(b []byte) bool {
	n := len(b)
	if n > 4096 {
		n = 4096
	}
	for _, c := range b[:n] {
		if c < 0x09 || (c > 0x0d && c < 0x20) || c == 0x7f {
			return false
		}
	}
	return true
}

func analyzePEM(fr *model.FileResult, data []byte, opts certinfo.Options) {
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		encrypted := block.Headers["Proc-Type"] == "4,ENCRYPTED"
		switch block.Type {
		case "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE":
			addCert(fr, block.Bytes, opts)
		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
			addTo(fr)(certinfo.AnalyzeCSR(block.Bytes, opts))
		case "X509 CRL":
			addTo(fr)(certinfo.AnalyzeCRL(block.Bytes, opts))
		case "PKCS7", "CMS":
			analyzePKCS7(fr, block.Bytes, opts)
		case "PUBLIC KEY":
			fr.Items = append(fr.Items, certinfo.AnalyzePublicKeyDER(block.Bytes))
		case "RSA PUBLIC KEY":
			if k, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
				fr.Items = append(fr.Items, certinfo.AnalyzePublicKey(k, "public-key"))
			} else {
				fr.Errors = append(fr.Errors, "RSA PUBLIC KEY: "+err.Error())
			}
		case "OPENSSH PRIVATE KEY":
			addTo(fr)(certinfo.AnalyzeOpenSSHPrivateKey(block.Bytes, opts))
		case "ENCRYPTED PRIVATE KEY":
			fr.Items = append(fr.Items, encryptedPKCS8(block.Bytes))
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY":
			if encrypted {
				ci := model.CertInfo{Kind: "private-key", ChainIndex: -1, KeyAlgorithm: strings.TrimSuffix(block.Type, " PRIVATE KEY")}
				t := true
				ci.Encrypted = &t
				ci.Comment = "legacy PEM encryption (" + block.Headers["DEK-Info"] + ")"
				ci.Findings = []model.Finding{certinfo.PrivateKeyFinding(true),
					{Severity: model.SevLow, Category: "key", Title: "Legacy PEM encryption", Detail: "OpenSSL traditional encryption uses a weak MD5-based KDF; prefer PKCS#8 with scrypt/PBKDF2."}}
				fr.Items = append(fr.Items, ci)
				continue
			}
			ci, err := privateKey(block.Type, block.Bytes)
			if err != nil {
				fr.Errors = append(fr.Errors, block.Type+": "+err.Error())
				continue
			}
			fr.Items = append(fr.Items, ci)
		case "DH PARAMETERS":
			var p struct{ P, G asn1.RawValue }
			if _, err := asn1.Unmarshal(block.Bytes, &p); err == nil {
				bits := len(bytes.TrimLeft(p.P.Bytes, "\x00")) * 8
				ci := model.CertInfo{Kind: "dh-parameters", ChainIndex: -1, KeyAlgorithm: "DH", KeyFamily: "DH", KeyBits: bits, KeyQuantum: model.QuantumVulnerable}
				if bits < 2048 {
					ci.Findings = append(ci.Findings, model.Finding{Severity: model.SevHigh, Category: "key", Title: fmt.Sprintf("Weak DH parameters (%d bits)", bits), Detail: "Logjam: use at least 2048-bit groups (RFC 7919 ffdhe)."})
				}
				fr.Items = append(fr.Items, ci)
			}
		case "SSH2 PUBLIC KEY":
			if ci, err := certinfo.AnalyzeSSHPublicKey(block.Bytes, opts); err == nil {
				fr.Items = append(fr.Items, ci)
			}
		case "PKCS12":
			fr.Items = append(fr.Items, pkcs12Item())
		default:
			fr.Errors = append(fr.Errors, "unsupported PEM block type "+block.Type)
		}
	}
	// SSH public keys mixed with PEM (e.g. a bundle of notes).
	analyzeSSHLines(fr, string(data), opts)
	if len(fr.Items) == 0 && len(fr.Errors) == 0 {
		fr.Errors = append(fr.Errors, "no decodable PEM blocks")
	}
}

func add(fr *model.FileResult, ci model.CertInfo, err error) {
	if err != nil {
		fr.Errors = append(fr.Errors, err.Error())
		return
	}
	fr.Items = append(fr.Items, ci)
}

// addTo adapts add for direct use with (CertInfo, error) returning calls.
func addTo(fr *model.FileResult) func(model.CertInfo, error) {
	return func(ci model.CertInfo, err error) { add(fr, ci, err) }
}

func addCert(fr *model.FileResult, der []byte, opts certinfo.Options) {
	ci, err := certinfo.AnalyzeRawCertificate(der, opts)
	add(fr, ci, err)
}

// analyzeDER tries the binary encodings in turn.
func analyzeDER(fr *model.FileResult, der []byte, opts certinfo.Options, _ string) {
	if certs, err := x509.ParseCertificates(der); err == nil && len(certs) > 0 {
		for _, c := range certs {
			fr.Items = append(fr.Items, certinfo.AnalyzeCertificate(c, withPEM(opts)))
		}
		return
	}
	if ci, err := certinfo.AnalyzeRawCertificate(der, opts); err == nil && ci.SignatureOID != "" && ci.KeyOID != "" {
		fr.Items = append(fr.Items, ci)
		return
	}
	if isPKCS7(der) {
		fr.Format = "PKCS#7 / CMS (DER)"
		analyzePKCS7(fr, der, opts)
		return
	}
	if isPKCS12(der) {
		fr.Format = "PKCS#12"
		fr.Items = append(fr.Items, pkcs12Item())
		return
	}
	if ci, err := certinfo.AnalyzeCSR(der, opts); err == nil {
		fr.Items = append(fr.Items, ci)
		return
	}
	if ci, err := certinfo.AnalyzeCRL(der, opts); err == nil {
		fr.Items = append(fr.Items, ci)
		return
	}
	if _, err := x509.ParsePKIXPublicKey(der); err == nil {
		fr.Items = append(fr.Items, certinfo.AnalyzePublicKeyDER(der))
		return
	}
	for _, t := range []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"} {
		if ci, err := privateKey(t, der); err == nil {
			fr.Items = append(fr.Items, ci)
			return
		}
	}
	if strings.HasPrefix(string(der), "openssh-key-v1\x00") {
		addTo(fr)(certinfo.AnalyzeOpenSSHPrivateKey(der, opts))
		return
	}
	// Generic SPKI with an algorithm Go does not know (e.g. ML-DSA keys).
	var spki struct {
		Alg struct {
			Algorithm asn1.ObjectIdentifier
			Params    asn1.RawValue `asn1:"optional"`
		}
		Key asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &spki); err == nil && len(rest) == 0 && len(spki.Alg.Algorithm) > 0 {
		fr.Items = append(fr.Items, certinfo.AnalyzePublicKeyDER(der))
		return
	}
	fr.Errors = append(fr.Errors, "unrecognised binary format (not DER X.509, PKCS#7, PKCS#12, CSR, CRL or key)")
}

func withPEM(o certinfo.Options) certinfo.Options { o.IncludePEM = true; return o }

func privateKey(typ string, der []byte) (model.CertInfo, error) {
	var pub any
	switch typ {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(der)
		if err != nil {
			return model.CertInfo{}, err
		}
		pub = &k.PublicKey
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(der)
		if err != nil {
			return model.CertInfo{}, err
		}
		pub = &k.PublicKey
	case "DSA PRIVATE KEY":
		ci := model.CertInfo{Kind: "private-key", ChainIndex: -1, KeyAlgorithm: "DSA", KeyFamily: "DSA", KeyQuantum: model.QuantumVulnerable}
		f := false
		ci.Encrypted = &f
		ci.Findings = []model.Finding{certinfo.PrivateKeyFinding(false), {Severity: model.SevHigh, Category: "key", Title: "DSA key", Detail: "DSA is deprecated."}}
		return ci, nil
	default:
		k, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return pkcs8Unknown(der, err)
		}
		if s, ok := k.(interface{ Public() crypto.PublicKey }); ok {
			pub = s.Public()
		}
	}
	ci := certinfo.AnalyzePublicKey(pub, "private-key")
	f := false
	ci.Encrypted = &f
	ci.Findings = append([]model.Finding{certinfo.PrivateKeyFinding(false)}, ci.Findings...)
	model.SortFindings(ci.Findings)
	return ci, nil
}

// pkcs8Unknown handles PKCS#8 keys whose algorithm Go cannot parse (ML-DSA,
// ML-KEM, SLH-DSA private keys), reporting the algorithm from the OID.
func pkcs8Unknown(der []byte, cause error) (model.CertInfo, error) {
	var p8 struct {
		Version int
		Alg     struct {
			Algorithm asn1.ObjectIdentifier
			Params    asn1.RawValue `asn1:"optional"`
		}
		Key asn1.RawValue
	}
	if _, err := asn1.Unmarshal(der, &p8); err != nil || len(p8.Alg.Algorithm) == 0 {
		return model.CertInfo{}, cause
	}
	// Build a fake SPKI with the same algorithm to reuse the OID tables.
	type ai struct {
		Algorithm asn1.ObjectIdentifier
	}
	spki, _ := asn1.Marshal(struct {
		Alg ai
		Key asn1.BitString
	}{ai{p8.Alg.Algorithm}, asn1.BitString{}})
	ci := certinfo.AnalyzePublicKeyDER(spki)
	ci.Kind = "private-key"
	ci.KeyBits = 0
	ci.SPKISHA256, ci.FingerprintSHA256 = "", ""
	f := false
	ci.Encrypted = &f
	ci.Findings = append([]model.Finding{certinfo.PrivateKeyFinding(false)}, ci.Findings...)
	model.SortFindings(ci.Findings)
	return ci, nil
}

func encryptedPKCS8(der []byte) model.CertInfo {
	ci := model.CertInfo{Kind: "private-key", ChainIndex: -1, KeyAlgorithm: "(encrypted PKCS#8)"}
	t := true
	ci.Encrypted = &t
	var epki struct {
		Alg struct {
			Algorithm asn1.ObjectIdentifier
			Params    asn1.RawValue `asn1:"optional"`
		}
		Data []byte
	}
	if _, err := asn1.Unmarshal(der, &epki); err == nil {
		switch epki.Alg.Algorithm.String() {
		case "1.2.840.113549.1.5.13":
			ci.Comment = "PBES2"
			if bytes.Contains(epki.Alg.Params.FullBytes, []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x04, 0x0b}) {
				ci.Comment += " / scrypt"
			} else {
				ci.Comment += " / PBKDF2"
			}
		default:
			ci.Comment = "encryption " + epki.Alg.Algorithm.String() + " (legacy PBES1)"
			ci.Findings = append(ci.Findings, model.Finding{Severity: model.SevLow, Category: "key", Title: "Legacy PKCS#5 v1.5 / PKCS#12 key encryption"})
		}
	}
	ci.Findings = append(ci.Findings, certinfo.PrivateKeyFinding(true))
	return ci
}

var (
	oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
)

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

func isPKCS7(der []byte) bool {
	var ci contentInfo
	_, err := asn1.Unmarshal(der, &ci)
	return err == nil && ci.ContentType.Equal(oidSignedData)
}

func isPKCS12(der []byte) bool {
	var pfx struct {
		Version  int
		AuthSafe contentInfo
		MacData  asn1.RawValue `asn1:"optional"`
	}
	_, err := asn1.Unmarshal(der, &pfx)
	return err == nil && pfx.Version == 3 && (pfx.AuthSafe.ContentType.Equal(oidData) || pfx.AuthSafe.ContentType.Equal(oidSignedData))
}

func pkcs12Item() model.CertInfo {
	return model.CertInfo{Kind: "pkcs12", ChainIndex: -1, KeyAlgorithm: "PKCS#12 container",
		Findings: []model.Finding{{Severity: model.SevInfo, Category: "key", Title: "PKCS#12 / PFX container",
			Detail: "Contents are password-protected. Extract with: openssl pkcs12 -in file.p12 -nokeys -out certs.pem, then check certs.pem."}}}
}

// analyzePKCS7 extracts the certificates (and CRLs) of a SignedData bundle.
func analyzePKCS7(fr *model.FileResult, der []byte, opts certinfo.Options) {
	var ci contentInfo
	if _, err := asn1.Unmarshal(der, &ci); err != nil || !ci.ContentType.Equal(oidSignedData) {
		fr.Errors = append(fr.Errors, "PKCS#7: not a SignedData structure")
		return
	}
	var sd struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		ContentInfo      asn1.RawValue
		Certificates     asn1.RawValue `asn1:"optional,tag:0"`
		CRLs             asn1.RawValue `asn1:"optional,tag:1"`
		SignerInfos      asn1.RawValue
	}
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		fr.Errors = append(fr.Errors, "PKCS#7: "+err.Error())
		return
	}
	certs := sd.Certificates.Bytes
	n := 0
	for len(certs) > 0 {
		var raw asn1.RawValue
		rest, err := asn1.Unmarshal(certs, &raw)
		if err != nil {
			break
		}
		if raw.Tag == asn1.TagSequence {
			addCert(fr, raw.FullBytes, opts)
			n++
		}
		certs = rest
	}
	crls := sd.CRLs.Bytes
	for len(crls) > 0 {
		var raw asn1.RawValue
		rest, err := asn1.Unmarshal(crls, &raw)
		if err != nil {
			break
		}
		addTo(fr)(certinfo.AnalyzeCRL(raw.FullBytes, opts))
		crls = rest
	}
	if n == 0 && len(sd.CRLs.Bytes) == 0 {
		fr.Errors = append(fr.Errors, "PKCS#7 bundle contains no certificates")
	}
}

// analyzeSSHLines parses authorized_keys / known_hosts / .pub lines and
// reports whether any key was found.
func analyzeSSHLines(fr *model.FileResult, text string, opts certinfo.Options) bool {
	found := false
	for i, line := range strings.Split(text, "\n") {
		ci, ok, err := certinfo.ParseAuthorizedKeyLine(line, opts)
		if !ok {
			continue
		}
		found = true
		if err != nil {
			fr.Errors = append(fr.Errors, fmt.Sprintf("line %d: %v", i+1, err))
			continue
		}
		if ci.Source == "" {
			ci.Source = fmt.Sprintf("%s line %d", fr.Name, i+1)
		} else {
			ci.Source = fmt.Sprintf("%s line %d (%s)", fr.Name, i+1, ci.Source)
		}
		fr.Items = append(fr.Items, ci)
	}
	return found
}

func analyzeRFC4716(fr *model.FileResult, text string, opts certinfo.Options) {
	for _, part := range strings.Split(text, "---- BEGIN SSH2 PUBLIC KEY ----")[1:] {
		body := strings.SplitN(part, "---- END SSH2 PUBLIC KEY ----", 2)[0]
		var b64 strings.Builder
		comment := ""
		cont := false
		for _, l := range strings.Split(body, "\n") {
			l = strings.TrimSpace(l)
			if l == "" {
				continue
			}
			if cont || strings.Contains(l, ":") {
				cont = strings.HasSuffix(l, "\\")
				if strings.HasPrefix(strings.ToLower(l), "comment:") {
					comment = strings.Trim(strings.TrimSpace(l[8:]), `"`)
				}
				continue
			}
			b64.WriteString(l)
		}
		blob, err := base64.StdEncoding.DecodeString(b64.String())
		if err != nil {
			fr.Errors = append(fr.Errors, "RFC 4716: "+err.Error())
			continue
		}
		ci, err := certinfo.AnalyzeSSHPublicKey(blob, opts)
		if err != nil {
			fr.Errors = append(fr.Errors, err.Error())
			continue
		}
		ci.Comment = comment
		fr.Items = append(fr.Items, ci)
	}
}
