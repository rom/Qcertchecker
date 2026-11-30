// Package model defines the result types shared by the scanners, the file
// analyser, the report writers and the web GUI. Everything here is plain data
// with JSON tags so a scan can be saved, reloaded and rendered anywhere.
package model

import (
	"sort"
	"time"
)

// Severity ranks a finding. The zero value is SevInfo.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
	SevOK       Severity = "ok"
)

// Rank orders severities: higher is worse. Unknown values rank as info.
func (s Severity) Rank() int {
	switch s {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	case SevOK:
		return 0
	default:
		return 1
	}
}

// ParseSeverity maps a string to a Severity, reporting whether it was valid.
func ParseSeverity(s string) (Severity, bool) {
	switch Severity(s) {
	case SevCritical, SevHigh, SevMedium, SevLow, SevInfo, SevOK:
		return Severity(s), true
	}
	return SevInfo, false
}

// Finding is one observation about a certificate, key or service.
type Finding struct {
	Severity Severity `json:"severity"`
	// Category groups findings: "certificate", "protocol", "cipher",
	// "key-exchange", "quantum", "ssh", "chain", "config".
	Category string `json:"category"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
}

// SortFindings orders findings worst-first, then by category and title.
func SortFindings(f []Finding) {
	sort.SliceStable(f, func(i, j int) bool {
		if f[i].Severity.Rank() != f[j].Severity.Rank() {
			return f[i].Severity.Rank() > f[j].Severity.Rank()
		}
		if f[i].Category != f[j].Category {
			return f[i].Category < f[j].Category
		}
		return f[i].Title < f[j].Title
	})
}

// WorstSeverity returns the most severe level in f (SevOK when empty).
func WorstSeverity(f []Finding) Severity {
	w := SevOK
	for _, x := range f {
		if x.Severity.Rank() > w.Rank() {
			w = x.Severity
		}
	}
	return w
}

// Quantum classifies an algorithm's resistance to a cryptographically
// relevant quantum computer.
type Quantum string

const (
	// QuantumVulnerable: classical public-key crypto (RSA, ECC, DH, DSA)
	// broken by Shor's algorithm.
	QuantumVulnerable Quantum = "quantum-vulnerable"
	// QuantumHybrid: a classical + post-quantum combination (e.g.
	// X25519MLKEM768, composite ML-DSA) — safe if either part holds.
	QuantumHybrid Quantum = "pq-hybrid"
	// QuantumSafe: a pure post-quantum algorithm (ML-KEM, ML-DSA, SLH-DSA…).
	QuantumSafe Quantum = "post-quantum"
	// QuantumNA: not applicable (symmetric primitives, unknown algorithms).
	QuantumNA Quantum = ""
)

// CertInfo describes one certificate, key, CSR or SSH key/certificate.
type CertInfo struct {
	// Kind: "x509-certificate", "x509-csr", "x509-crl", "public-key",
	// "private-key", "ssh-public-key", "ssh-certificate",
	// "ssh-private-key", "pkcs12".
	Kind string `json:"kind"`
	// Source names where it came from (file name, "chain[0]", host key…).
	Source string `json:"source,omitempty"`
	// ChainIndex is the position within a served chain (0 = leaf), or -1.
	ChainIndex int `json:"chainIndex"`

	Subject      string   `json:"subject,omitempty"`
	Issuer       string   `json:"issuer,omitempty"`
	CommonName   string   `json:"commonName,omitempty"`
	SANs         []string `json:"sans,omitempty"`
	Serial       string   `json:"serial,omitempty"`
	Version      int      `json:"version,omitempty"`
	IsCA         bool     `json:"isCA,omitempty"`
	SelfSigned   bool     `json:"selfSigned,omitempty"`
	PathLen      *int     `json:"pathLen,omitempty"`
	KeyUsage     []string `json:"keyUsage,omitempty"`
	ExtKeyUsage  []string `json:"extKeyUsage,omitempty"`
	OCSPServers  []string `json:"ocspServers,omitempty"`
	CRLPoints    []string `json:"crlPoints,omitempty"`
	IssuerURLs   []string `json:"issuerUrls,omitempty"`
	Policies     []string `json:"policies,omitempty"`
	MustStaple   bool     `json:"mustStaple,omitempty"`
	SCTCount     int      `json:"sctCount,omitempty"`
	Extensions   []string `json:"extensions,omitempty"`
	ValidityDays int      `json:"validityDays,omitempty"`

	NotBefore *time.Time `json:"notBefore,omitempty"`
	NotAfter  *time.Time `json:"notAfter,omitempty"`
	// DaysLeft until NotAfter at analysis time (negative when expired).
	DaysLeft *int `json:"daysLeft,omitempty"`

	// Public key.
	KeyAlgorithm string `json:"keyAlgorithm,omitempty"` // "RSA", "ECDSA", "Ed25519", "ML-DSA-65"…
	KeyFamily    string `json:"keyFamily,omitempty"`    // "RSA", "EC", "EdDSA", "DSA", "PQC", "Composite", "Unknown"
	KeyBits      int    `json:"keyBits,omitempty"`
	Curve        string `json:"curve,omitempty"`
	KeyOID       string `json:"keyOid,omitempty"`
	RSAExponent  int    `json:"rsaExponent,omitempty"`
	// SecurityBits is the estimated classical security strength.
	SecurityBits int `json:"securityBits,omitempty"`

	SignatureAlgorithm string `json:"signatureAlgorithm,omitempty"`
	SignatureOID       string `json:"signatureOid,omitempty"`
	SignatureHash      string `json:"signatureHash,omitempty"`

	KeyQuantum Quantum `json:"keyQuantum,omitempty"`
	SigQuantum Quantum `json:"sigQuantum,omitempty"`

	FingerprintSHA256 string `json:"fingerprintSha256,omitempty"`
	FingerprintSHA1   string `json:"fingerprintSha1,omitempty"`
	SPKISHA256        string `json:"spkiSha256,omitempty"` // base64, HPKP/pinning style

	// SSH-specific.
	SSHKeyType    string   `json:"sshKeyType,omitempty"`
	SSHCertType   string   `json:"sshCertType,omitempty"` // "user" / "host"
	SSHKeyID      string   `json:"sshKeyId,omitempty"`
	SSHPrincipals []string `json:"sshPrincipals,omitempty"`
	SSHCAKey      string   `json:"sshCaKey,omitempty"`
	SSHCritical   []string `json:"sshCriticalOptions,omitempty"`
	SSHExtensions []string `json:"sshExtensions,omitempty"`
	Comment       string   `json:"comment,omitempty"`
	Encrypted     *bool    `json:"encrypted,omitempty"` // private keys

	// Trust (only set for served chains).
	Trusted *bool `json:"trusted,omitempty"`

	PEM      string    `json:"pem,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
}

// ProtocolSupport records whether one protocol version is accepted.
type ProtocolSupport struct {
	Name      string `json:"name"` // "SSLv2", "SSLv3", "TLS 1.0" … "TLS 1.3"
	Version   uint16 `json:"version"`
	Supported bool   `json:"supported"`
	// Error is set when the probe could not reach a verdict.
	Error string `json:"error,omitempty"`
}

// CipherSuite is one accepted cipher suite.
type CipherSuite struct {
	Protocol string `json:"protocol"`
	ID       uint16 `json:"id"`
	Name     string `json:"name"`
	KeyExch  string `json:"keyExchange,omitempty"`
	Auth     string `json:"auth,omitempty"`
	Cipher   string `json:"cipher,omitempty"`
	Bits     int    `json:"bits,omitempty"`
	MAC      string `json:"mac,omitempty"`
	AEAD     bool   `json:"aead,omitempty"`
	PFS      bool   `json:"pfs,omitempty"`
	// Strength: "strong", "acceptable", "weak", "insecure".
	Strength string `json:"strength"`
	Note     string `json:"note,omitempty"`
	// KexDetail is the actual ephemeral parameter seen when probed, e.g.
	// "ECDH x25519" or "DH 1024 bits".
	KexDetail string `json:"kexDetail,omitempty"`
}

// Group is one key-exchange group (TLS supported_groups).
type Group struct {
	ID       uint16  `json:"id"`
	Name     string  `json:"name"`
	Protocol string  `json:"protocol"` // where it was observed
	Quantum  Quantum `json:"quantum"`
	Bits     int     `json:"bits,omitempty"` // classical security bits
	Strength string  `json:"strength"`
}

// TLSResult is the outcome of a TLS scan of one endpoint.
type TLSResult struct {
	SNI      string `json:"sni,omitempty"`
	StartTLS string `json:"starttls,omitempty"`

	Protocols     []ProtocolSupport `json:"protocols"`
	CipherSuites  []CipherSuite     `json:"cipherSuites,omitempty"`
	ServerOrder   map[string]bool   `json:"serverCipherOrder,omitempty"` // per protocol
	Groups        []Group           `json:"groups,omitempty"`
	SigSchemes    []string          `json:"signatureSchemes,omitempty"`
	NegotiatedPQ  string            `json:"negotiatedGroup,omitempty"` // group a modern client gets
	ALPN          []string          `json:"alpn,omitempty"`
	SecureReneg   *bool             `json:"secureRenegotiation,omitempty"`
	Compression   *bool             `json:"compression,omitempty"`
	SessionTicket *bool             `json:"sessionTicket,omitempty"`
	ExtMasterSec  *bool             `json:"extendedMasterSecret,omitempty"`
	FallbackSCSV  *bool             `json:"fallbackScsv,omitempty"`
	Heartbeat     *bool             `json:"heartbeat,omitempty"`
	OCSPStapled   bool              `json:"ocspStapled,omitempty"`

	Chains        [][]CertInfo `json:"chains,omitempty"` // one per distinct leaf
	ChainTrusted  *bool        `json:"chainTrusted,omitempty"`
	ChainError    string       `json:"chainError,omitempty"`
	HostnameMatch *bool        `json:"hostnameMatch,omitempty"`
}

// SSHAlgorithm is one algorithm offered by an SSH server.
type SSHAlgorithm struct {
	Name     string  `json:"name"`
	Strength string  `json:"strength"` // strong / acceptable / weak / insecure / unknown
	Quantum  Quantum `json:"quantum,omitempty"`
	Note     string  `json:"note,omitempty"`
}

// SSHResult is the outcome of an SSH scan of one endpoint.
type SSHResult struct {
	Banner          string         `json:"banner"`
	ProtoVersion    string         `json:"protoVersion"`
	Software        string         `json:"software,omitempty"`
	Comments        string         `json:"comments,omitempty"`
	KexAlgorithms   []SSHAlgorithm `json:"kexAlgorithms"`
	HostKeyAlgs     []SSHAlgorithm `json:"hostKeyAlgorithms"`
	Ciphers         []SSHAlgorithm `json:"ciphers"`
	MACs            []SSHAlgorithm `json:"macs"`
	Compression     []string       `json:"compression,omitempty"`
	StrictKex       bool           `json:"strictKex"`
	ExtInfo         bool           `json:"extInfo,omitempty"`
	HostKeys        []CertInfo     `json:"hostKeys,omitempty"`
	HostKeyErrors   []string       `json:"hostKeyErrors,omitempty"`
	FirstKexFollows bool           `json:"firstKexFollows,omitempty"`
}

// QuantumSummary is a plain-language post-quantum readiness verdict.
type QuantumSummary struct {
	// KeyExchange: does the service support a PQ/hybrid key exchange
	// (protection against harvest-now-decrypt-later)?
	KeyExchange Quantum `json:"keyExchange"`
	// Authentication: are the certificates / host keys post-quantum?
	Authentication Quantum  `json:"authentication"`
	PQAlgorithms   []string `json:"pqAlgorithms,omitempty"`
	Verdict        string   `json:"verdict"`
}

// ServiceResult is everything learned about one host:port.
type ServiceResult struct {
	Target   string `json:"target"`
	Host     string `json:"host"`
	IP       string `json:"ip,omitempty"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // "tls", "ssh", "closed", "unknown"
	Error    string `json:"error,omitempty"`

	TLS *TLSResult `json:"tls,omitempty"`
	SSH *SSHResult `json:"ssh,omitempty"`

	Quantum  *QuantumSummary `json:"quantum,omitempty"`
	Grade    string          `json:"grade,omitempty"`
	Findings []Finding       `json:"findings,omitempty"`

	Started  time.Time `json:"started"`
	Duration string    `json:"duration,omitempty"`
}

// FileResult is the analysis of one uploaded or local file.
type FileResult struct {
	Name   string     `json:"name"`
	Size   int        `json:"size"`
	Format string     `json:"format,omitempty"` // "PEM", "DER", "OpenSSH", "PKCS#7"…
	Items  []CertInfo `json:"items"`
	Errors []string   `json:"errors,omitempty"`
}

// ScanResult bundles a whole run.
type ScanResult struct {
	Tool     string          `json:"tool"`
	Version  string          `json:"version"`
	Started  time.Time       `json:"started"`
	Finished time.Time       `json:"finished"`
	Targets  []string        `json:"targets,omitempty"`
	Services []ServiceResult `json:"services,omitempty"`
	Files    []FileResult    `json:"files,omitempty"`
}

// AllFindings returns (location, finding) pairs across the whole run, used by
// flat report formats and severity gating.
func (r *ScanResult) AllFindings() []LocatedFinding {
	var out []LocatedFinding
	for _, s := range r.Services {
		loc := s.Host + ":" + itoa(s.Port)
		for _, f := range s.Findings {
			out = append(out, LocatedFinding{Location: loc, Finding: f})
		}
	}
	for _, fr := range r.Files {
		for i, it := range fr.Items {
			loc := fr.Name
			if len(fr.Items) > 1 {
				loc += "#" + itoa(i+1)
			}
			for _, f := range it.Findings {
				out = append(out, LocatedFinding{Location: loc, Finding: f})
			}
		}
	}
	return out
}

// LocatedFinding pairs a finding with where it was found.
type LocatedFinding struct {
	Location string `json:"location"`
	Finding
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
