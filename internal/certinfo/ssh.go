package certinfo

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// sshReader decodes SSH wire-format fields (RFC 4251).
type sshReader struct {
	b   []byte
	err error
}

func (r *sshReader) u32() uint32 {
	if r.err != nil || len(r.b) < 4 {
		r.err = errors.New("ssh: truncated")
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *sshReader) u64() uint64 {
	if r.err != nil || len(r.b) < 8 {
		r.err = errors.New("ssh: truncated")
		return 0
	}
	v := binary.BigEndian.Uint64(r.b)
	r.b = r.b[8:]
	return v
}

func (r *sshReader) str() []byte {
	n := r.u32()
	if r.err != nil || uint32(len(r.b)) < n {
		r.err = errors.New("ssh: truncated string")
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *sshReader) mpint() *big.Int {
	return new(big.Int).SetBytes(r.str())
}

// sshKeyAlg describes an SSH public-key algorithm name.
func sshKeyAlg(t string) (name, family string, q model.Quantum) {
	base := strings.TrimSuffix(t, "-cert-v01@openssh.com")
	lb := strings.ToLower(base)
	switch {
	case base == "ssh-rsa" || strings.HasPrefix(base, "rsa-sha2"):
		return "RSA", "RSA", qv
	case base == "ssh-dss":
		return "DSA", "DSA", qv
	case strings.HasPrefix(base, "ecdsa-sha2-"), strings.HasPrefix(base, "sk-ecdsa-sha2-"):
		return "ECDSA", "EC", qv
	case base == "ssh-ed25519", base == "sk-ssh-ed25519@openssh.com":
		return "Ed25519", "EdDSA", qv
	case base == "ssh-ed448":
		return "Ed448", "EdDSA", qv
	case strings.Contains(lb, "mldsa") || strings.Contains(lb, "ml-dsa") || strings.Contains(lb, "dilithium") ||
		strings.Contains(lb, "falcon") || strings.Contains(lb, "sphincs") || strings.Contains(lb, "slhdsa"):
		if strings.Contains(lb, "ed25519") || strings.Contains(lb, "rsa") || strings.Contains(lb, "p256") || strings.Contains(lb, "p384") {
			return base, "Composite", qh
		}
		return base, "PQC", qs
	}
	return base, "Unknown", model.QuantumNA
}

// SSHFingerprint is OpenSSH's "SHA256:base64" form.
func SSHFingerprint(blob []byte) string {
	s := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

// AnalyzeSSHPublicKey decodes an SSH public key or certificate wire blob.
func AnalyzeSSHPublicKey(blob []byte, opts Options) (model.CertInfo, error) {
	r := &sshReader{b: blob}
	t := string(r.str())
	if r.err != nil {
		return model.CertInfo{}, r.err
	}
	ci := model.CertInfo{Kind: "ssh-public-key", ChainIndex: -1, SSHKeyType: t}
	ci.KeyAlgorithm, ci.KeyFamily, ci.KeyQuantum = sshKeyAlg(t)
	ci.FingerprintSHA256 = SSHFingerprint(blob)
	ci.FingerprintSHA1 = "MD5:" + md5Fingerprint(blob)
	isCert := strings.HasSuffix(t, "-cert-v01@openssh.com")
	if isCert {
		ci.Kind = "ssh-certificate"
		r.str() // nonce
	}
	readSSHKeyFields(r, t, &ci)
	if r.err != nil {
		return ci, fmt.Errorf("ssh %s key: %w", t, r.err)
	}
	if isCert {
		ci.Serial = fmt.Sprintf("%d", r.u64())
		switch r.u32() {
		case 1:
			ci.SSHCertType = "user"
		case 2:
			ci.SSHCertType = "host"
		default:
			ci.SSHCertType = "unknown"
		}
		ci.SSHKeyID = string(r.str())
		pr := &sshReader{b: r.str()}
		for len(pr.b) > 0 && pr.err == nil {
			ci.SSHPrincipals = append(ci.SSHPrincipals, string(pr.str()))
		}
		va, vb := r.u64(), r.u64()
		ci.SSHCritical = sshOptions(r.str())
		ci.SSHExtensions = sshOptions(r.str())
		r.str() // reserved
		caBlob := r.str()
		sig := &sshReader{b: r.str()}
		sigAlg := string(sig.str())
		if r.err != nil {
			return ci, fmt.Errorf("ssh certificate: %w", r.err)
		}
		if va > 0 {
			t := time.Unix(int64(va), 0).UTC()
			ci.NotBefore = &t
		}
		if vb != ^uint64(0) && vb < 1<<62 {
			t := time.Unix(int64(vb), 0).UTC()
			ci.NotAfter = &t
			d := int(t.Sub(opts.now()).Hours() / 24)
			ci.DaysLeft = &d
		}
		if ca, err := AnalyzeSSHPublicKey(caBlob, Options{Now: opts.Now}); err == nil {
			desc := ca.KeyAlgorithm
			if ca.KeyBits > 0 {
				desc += fmt.Sprintf(" %d", ca.KeyBits)
			}
			ci.SSHCAKey = desc + " " + ca.FingerprintSHA256
			ci.Issuer = "CA " + ca.FingerprintSHA256
		}
		ci.SignatureAlgorithm = sigAlg
		_, _, ci.SigQuantum = sshKeyAlg(sigAlg)
		ci.Subject = ci.SSHKeyID
	}
	ci.Findings = sshKeyFindings(&ci, opts)
	model.SortFindings(ci.Findings)
	return ci, nil
}

func readSSHKeyFields(r *sshReader, t string, ci *model.CertInfo) {
	base := strings.TrimSuffix(t, "-cert-v01@openssh.com")
	switch {
	case base == "ssh-rsa":
		e := r.mpint()
		n := r.mpint()
		if r.err == nil {
			ci.KeyBits = n.BitLen()
			if e.IsInt64() {
				ci.RSAExponent = int(e.Int64())
			}
			ci.SecurityBits = rsaSecurity(ci.KeyBits)
		}
	case base == "ssh-dss":
		p := r.mpint()
		r.mpint()
		r.mpint()
		r.mpint()
		if r.err == nil {
			ci.KeyBits = p.BitLen()
			ci.SecurityBits = rsaSecurity(ci.KeyBits)
		}
	case strings.HasPrefix(base, "ecdsa-sha2-"), strings.HasPrefix(base, "sk-ecdsa-sha2-"):
		curve := string(r.str())
		r.str()
		switch curve {
		case "nistp256":
			ci.Curve, ci.KeyBits = "P-256", 256
		case "nistp384":
			ci.Curve, ci.KeyBits = "P-384", 384
		case "nistp521":
			ci.Curve, ci.KeyBits = "P-521", 521
		default:
			ci.Curve = curve
		}
		ci.SecurityBits = ci.KeyBits / 2
		if strings.HasPrefix(base, "sk-") {
			ci.Comment = "FIDO/U2F security key, application " + string(r.str())
		}
	case base == "ssh-ed25519", base == "sk-ssh-ed25519@openssh.com":
		r.str()
		ci.KeyBits, ci.SecurityBits = 256, 128
		if strings.HasPrefix(base, "sk-") {
			ci.Comment = "FIDO/U2F security key, application " + string(r.str())
		}
	case base == "ssh-ed448":
		r.str()
		ci.KeyBits, ci.SecurityBits = 456, 224
	default:
		// Unknown/PQ key: a single opaque string is the common layout. We
		// cannot know for sure, so record the remaining size.
		k := r.str()
		if r.err == nil {
			ci.KeyBits = len(k) * 8
		}
		r.err = nil
	}
}

func sshOptions(b []byte) []string {
	r := &sshReader{b: b}
	var out []string
	for len(r.b) > 0 && r.err == nil {
		name := string(r.str())
		data := r.str()
		if len(data) > 4 {
			inner := &sshReader{b: data}
			v := inner.str()
			if inner.err == nil && len(inner.b) == 0 {
				name += "=" + string(v)
			}
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func sshKeyFindings(ci *model.CertInfo, opts Options) []model.Finding {
	f := keyFindings(ci)
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "ssh", Title: title, Detail: detail})
	}
	if ci.Kind == "ssh-certificate" {
		if ci.NotAfter != nil && opts.now().After(*ci.NotAfter) {
			add(model.SevCritical, "SSH certificate expired", "Expired "+ci.NotAfter.Format(time.RFC3339)+".")
		} else if ci.NotBefore != nil && opts.now().Before(*ci.NotBefore) {
			add(model.SevHigh, "SSH certificate not yet valid", "")
		} else if ci.NotAfter == nil {
			add(model.SevLow, "SSH certificate never expires", "valid_before is 'forever'; prefer short-lived certificates.")
		}
		if len(ci.SSHPrincipals) == 0 {
			add(model.SevMedium, "SSH certificate has no principals", "An empty principal list means the certificate is valid for ANY user/host.")
		}
		if ci.SignatureAlgorithm == "ssh-rsa" {
			add(model.SevMedium, "SSH certificate signed with ssh-rsa (SHA-1)", "OpenSSH ≥8.2 rejects SHA-1 RSA certificate signatures by default.")
		}
	}
	return f
}

// ParseAuthorizedKeyLine parses one line of authorized_keys / known_hosts /
// *.pub format. It returns ok=false when the line holds no key.
func ParseAuthorizedKeyLine(line string, opts Options) (model.CertInfo, bool, error) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return model.CertInfo{}, false, nil
	}
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		if !looksLikeSSHKeyType(fields[i]) {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(fields[i+1])
		if err != nil {
			continue
		}
		ci, err := AnalyzeSSHPublicKey(blob, opts)
		if err != nil {
			return ci, true, err
		}
		if i+2 < len(fields) {
			if ci.Comment != "" {
				ci.Comment += "; "
			}
			ci.Comment += strings.Join(fields[i+2:], " ")
		}
		if i > 0 {
			pre := strings.Join(fields[:i], " ")
			if strings.HasPrefix(pre, "@cert-authority") || strings.HasPrefix(pre, "@revoked") {
				ci.Source = pre
			} else if ci.Comment == "" {
				ci.Comment = "options/hosts: " + pre
			} else {
				ci.Comment = "options/hosts: " + pre + "; " + ci.Comment
			}
		}
		return ci, true, nil
	}
	return model.CertInfo{}, false, nil
}

func looksLikeSSHKeyType(s string) bool {
	return strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-sha2-") ||
		strings.HasPrefix(s, "sk-") || strings.HasPrefix(s, "rsa-sha2-") ||
		strings.Contains(s, "@openssh.com") || strings.Contains(s, "mldsa")
}

// AnalyzeOpenSSHPrivateKey reads the public half and cipher of an
// "openssh-key-v1" private key container (without decrypting it).
func AnalyzeOpenSSHPrivateKey(der []byte, opts Options) (model.CertInfo, error) {
	const magic = "openssh-key-v1\x00"
	if !strings.HasPrefix(string(der), magic) {
		return model.CertInfo{}, errors.New("not an openssh-key-v1 container")
	}
	r := &sshReader{b: der[len(magic):]}
	cipher := string(r.str())
	kdf := string(r.str())
	r.str() // kdf options
	n := r.u32()
	if r.err != nil || n == 0 {
		return model.CertInfo{}, errors.New("openssh private key: truncated header")
	}
	pub := r.str()
	ci, err := AnalyzeSSHPublicKey(pub, opts)
	if err != nil {
		return ci, err
	}
	ci.Kind = "ssh-private-key"
	enc := cipher != "none"
	ci.Encrypted = &enc
	ci.Comment = strings.TrimSpace(fmt.Sprintf("cipher=%s kdf=%s %s", cipher, kdf, ci.Comment))
	ci.Findings = append(ci.Findings, privateKeyFinding(enc))
	model.SortFindings(ci.Findings)
	return ci, nil
}

func privateKeyFinding(encrypted bool) model.Finding {
	if encrypted {
		return model.Finding{Severity: model.SevInfo, Category: "key", Title: "Encrypted private key",
			Detail: "The file contains private key material protected by a passphrase. Do not share it."}
	}
	return model.Finding{Severity: model.SevMedium, Category: "key", Title: "Unencrypted private key",
		Detail: "The file contains private key material with no passphrase. Anyone with this file can impersonate the key owner."}
}

// PrivateKeyFinding is exported for the file analyser.
func PrivateKeyFinding(encrypted bool) model.Finding { return privateKeyFinding(encrypted) }
