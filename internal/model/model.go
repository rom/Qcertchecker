// Package model defines the result types shared by the scanners, the file
// analyser, the report writers and the web GUI. Everything here is plain data
// with JSON tags so a scan can be saved, reloaded and rendered anywhere.
package model

import (
	"sort"
	"strings"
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

	// Change is the comparison with the certificate cache (nil when the
	// cache is disabled).
	Change *CertChange `json:"change,omitempty"`
}

// Certificate cache statuses.
const (
	ChangeNew       = "new"
	ChangeUnchanged = "unchanged"
	ChangeChanged   = "changed"
	ChangeExcluded  = "excluded"
)

// CertChange describes how a certificate compares with its cached copy.
type CertChange struct {
	Status    string     `json:"status"`             // new / unchanged / changed / excluded
	CacheKey  string     `json:"cacheKey,omitempty"` // e.g. "example.com:443#chain:ECDSA"
	FirstSeen *time.Time `json:"firstSeen,omitempty"`
	LastSeen  *time.Time `json:"lastSeen,omitempty"` // previous check
	// PreviousFingerprint is the cached SHA-256 fingerprint when changed.
	PreviousFingerprint string `json:"previousFingerprint,omitempty"`
	// Changes lists each field that differs ("issuer: A → B").
	Changes []string `json:"changes,omitempty"`
	// Renewal is true when only validity/serial/key changed (a routine
	// re-issue of the same identity by the same issuer).
	Renewal bool `json:"renewal,omitempty"`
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

	// Vulnerabilities lists every known-attack check with its verdict.
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
	// Simulations shows what common clients would negotiate.
	Simulations []ClientSim `json:"simulations,omitempty"`
	// HTTP holds security-relevant HTTP response headers (HTTPS only).
	HTTP *HTTPInfo `json:"http,omitempty"`

	Chains [][]CertInfo `json:"chains,omitempty"` // one per distinct leaf
	// MissingIntermediates are issuer certificates the server should have
	// sent, fetched from the leaf's AIA caIssuers URL.
	MissingIntermediates []CertInfo `json:"missingIntermediates,omitempty"`
	ChainTrusted         *bool      `json:"chainTrusted,omitempty"`
	ChainError           string     `json:"chainError,omitempty"`
	HostnameMatch        *bool      `json:"hostnameMatch,omitempty"`
	// Revocation is the live OCSP / CRL check of the first chain's leaf.
	Revocation *RevocationResult `json:"revocation,omitempty"`
	// CT summarises Certificate Transparency for the first chain's leaf.
	CT *CTResult `json:"ct,omitempty"`
}

// Vulnerability statuses.
const (
	VulnVulnerable    = "vulnerable"
	VulnNotVulnerable = "not vulnerable"
	VulnInconclusive  = "inconclusive"
	VulnNotTested     = "not tested"
)

// Vulnerability is the verdict of one known-attack check.
type Vulnerability struct {
	ID       string   `json:"id"`            // short key, e.g. "heartbleed"
	Name     string   `json:"name"`          // "Heartbleed"
	CVE      string   `json:"cve,omitempty"` // "CVE-2014-0160"
	Status   string   `json:"status"`        // see Vuln* constants
	Severity Severity `json:"severity"`      // severity if vulnerable
	Active   bool     `json:"active"`        // true when probed, false when derived
	Detail   string   `json:"detail,omitempty"`
}

// ClientSim is the result of simulating one client's ClientHello.
type ClientSim struct {
	Client   string  `json:"client"`
	Protocol string  `json:"protocol,omitempty"`
	Cipher   string  `json:"cipher,omitempty"`
	Group    string  `json:"group,omitempty"`
	Quantum  Quantum `json:"quantum,omitempty"` // of the negotiated key exchange
	Error    string  `json:"error,omitempty"`
}

// HTTPInfo records HTTP response headers relevant to TLS deployment.
type HTTPInfo struct {
	Status          int    `json:"status"`
	Server          string `json:"server,omitempty"`
	HSTS            string `json:"hsts,omitempty"`
	HSTSMaxAge      int64  `json:"hstsMaxAge,omitempty"`
	HSTSSubdomains  bool   `json:"hstsIncludeSubdomains,omitempty"`
	HSTSPreload     bool   `json:"hstsPreload,omitempty"`
	ContentEncoding string `json:"contentEncoding,omitempty"`
	HPKP            bool   `json:"hpkp,omitempty"`
	AltSvc          string `json:"altSvc,omitempty"` // e.g. h3=":443"; ma=86400
	Error           string `json:"error,omitempty"`
}

// MailPolicy is the e-mail transport-security policy of a domain (MX
// targets): MTA-STS (RFC 8461) and TLS-RPT (RFC 8460).
type MailPolicy struct {
	Domain       string    `json:"domain"`
	MX           []string  `json:"mx,omitempty"`
	MTASTSTXT    string    `json:"mtaStsTxt,omitempty"`
	MTASTSMode   string    `json:"mtaStsMode,omitempty"` // enforce / testing / none
	MTASTSMX     []string  `json:"mtaStsMx,omitempty"`
	MTASTSMaxAge int64     `json:"mtaStsMaxAge,omitempty"`
	TLSRPT       string    `json:"tlsRpt,omitempty"`
	Error        string    `json:"error,omitempty"`
	Findings     []Finding `json:"findings,omitempty"`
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

// RDPProtocol is one RDP security layer and whether the server accepts it.
type RDPProtocol struct {
	Name      string `json:"name"` // "Standard RDP security", "TLS", "CredSSP (NLA)", "RDSTLS", "CredSSP with early user auth"
	Flag      uint32 `json:"flag"`
	Supported bool   `json:"supported"`
	Detail    string `json:"detail,omitempty"`
}

// RDPResult describes an RDP server's security negotiation.
type RDPResult struct {
	Protocols []RDPProtocol `json:"protocols"`
	// NLARequired: the server refuses every protocol except CredSSP.
	NLARequired bool `json:"nlaRequired"`
	// StandardSecurity: legacy RDP encryption (RC4, no server auth) accepted.
	StandardSecurity bool   `json:"standardSecurity"`
	Error            string `json:"error,omitempty"`
}

// IKETransform is one IKE transform the server accepted (or refused).
type IKETransform struct {
	Type      string  `json:"type"` // "encryption", "prf", "integrity", "dh", "addke"
	ID        int     `json:"id"`
	KeyLen    int     `json:"keyLength,omitempty"`
	Name      string  `json:"name"`
	Supported bool    `json:"supported"`
	Strength  string  `json:"strength"`
	Quantum   Quantum `json:"quantum,omitempty"`
	Note      string  `json:"note,omitempty"`
}

// IKEResult describes an IKE/IPsec responder.
type IKEResult struct {
	Port int  `json:"port"`
	NATT bool `json:"natt"` // probed with the RFC 3948 non-ESP marker (UDP 4500)

	IKEv2 bool `json:"ikev2"`
	// IKEv1MainMode / IKEv1Aggressive: legacy IKEv1 exchanges answered.
	IKEv1MainMode   bool `json:"ikev1MainMode"`
	IKEv1Aggressive bool `json:"ikev1Aggressive"`
	// IKEv1AggressivePSK: aggressive mode with pre-shared keys answered
	// (the response hash allows offline PSK cracking).
	IKEv1AggressivePSK bool `json:"ikev1AggressivePsk"`

	Transforms     []IKETransform `json:"transforms,omitempty"`
	PreferredGroup string         `json:"preferredGroup,omitempty"`
	CookieRequired bool           `json:"cookieRequired,omitempty"`
	Fragmentation  bool           `json:"fragmentation,omitempty"`
	Intermediate   bool           `json:"intermediateExchange,omitempty"` // RFC 9242
	CertRequests   int            `json:"certRequests,omitempty"`         // CA hashes in CERTREQ
	VendorIDs      []string       `json:"vendorIds,omitempty"`
	Error          string         `json:"error,omitempty"`
}

// DNSKey is one DNSKEY record.
type DNSKey struct {
	Tag       uint16  `json:"keyTag"`
	Flags     uint16  `json:"flags"`
	Role      string  `json:"role"` // KSK / ZSK
	Algorithm int     `json:"algorithm"`
	AlgName   string  `json:"algorithmName"`
	Bits      int     `json:"bits,omitempty"`
	Quantum   Quantum `json:"quantum,omitempty"`
	Strength  string  `json:"strength"`
}

// DNSDS is one DS record at the parent.
type DNSDS struct {
	Tag        uint16 `json:"keyTag"`
	Algorithm  int    `json:"algorithm"`
	DigestType int    `json:"digestType"`
	DigestName string `json:"digestName"`
	Matches    bool   `json:"matchesDnskey"`
}

// DNSSig is one RRSIG and its verification result.
type DNSSig struct {
	Covers     string    `json:"covers"` // RR type covered
	Tag        uint16    `json:"keyTag"`
	Algorithm  int       `json:"algorithm"`
	Inception  time.Time `json:"inception"`
	Expiration time.Time `json:"expiration"`
	DaysLeft   int       `json:"daysLeft"`
	Valid      *bool     `json:"valid,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// DNSNameserver is one authoritative server of a zone.
type DNSNameserver struct {
	Name      string `json:"name"`
	IP        string `json:"ip,omitempty"`
	UDP       bool   `json:"udp"`
	TCP       bool   `json:"tcp"`
	Serial    uint32 `json:"serial,omitempty"`
	Recursion bool   `json:"recursion,omitempty"` // answers recursive queries
	Error     string `json:"error,omitempty"`
}

// DNSResult holds DNS server and/or DNSSEC zone checks.
type DNSResult struct {
	// Server checks (a host on port 53).
	UDP          bool   `json:"udp"`
	TCP          bool   `json:"tcp"`
	Recursive    bool   `json:"recursive"`
	OpenResolver bool   `json:"openResolver"`
	Validates    *bool  `json:"validatesDnssec,omitempty"`
	Version      string `json:"version,omitempty"` // version.bind
	EDNS         bool   `json:"edns"`

	// Zone checks (dnssec:zone targets).
	Zone        string          `json:"zone,omitempty"`
	Resolver    string          `json:"resolver,omitempty"`
	Signed      bool            `json:"signed"`
	Secure      bool            `json:"secure"` // DS→DNSKEY→RRSIG chain verified
	Keys        []DNSKey        `json:"keys,omitempty"`
	DS          []DNSDS         `json:"ds,omitempty"`
	Signatures  []DNSSig        `json:"signatures,omitempty"`
	Denial      string          `json:"denial,omitempty"` // NSEC / NSEC3
	NSEC3Iter   int             `json:"nsec3Iterations,omitempty"`
	NSEC3Salt   string          `json:"nsec3Salt,omitempty"`
	NSEC3OptOut bool            `json:"nsec3OptOut,omitempty"`
	Nameservers []DNSNameserver `json:"nameservers,omitempty"`
	Error       string          `json:"error,omitempty"`
}

// SMBDialect is one SMB dialect and whether the server accepts it.
type SMBDialect struct {
	Name      string `json:"name"` // "SMB 1 (NT LM 0.12)", "SMB 2.0.2" … "SMB 3.1.1"
	Code      uint16 `json:"code,omitempty"`
	Supported bool   `json:"supported"`
}

// SMBResult describes an SMB server's negotiation.
type SMBResult struct {
	Dialects          []SMBDialect `json:"dialects"`
	SMB1              bool         `json:"smb1"`
	MaxDialect        string       `json:"maxDialect,omitempty"`
	SigningEnabled    bool         `json:"signingEnabled"`
	SigningRequired   bool         `json:"signingRequired"`
	EncryptionCap     bool         `json:"encryptionCapable"` // SMB 3.x capability flag
	Ciphers           []string     `json:"ciphers,omitempty"` // SMB 3.1.1 negotiated/accepted
	SigningAlgorithms []string     `json:"signingAlgorithms,omitempty"`
	PreauthIntegrity  string       `json:"preauthIntegrity,omitempty"`
	Compression       []string     `json:"compression,omitempty"`
	AuthMechanisms    []string     `json:"authMechanisms,omitempty"` // from the SPNEGO hint
	ServerGUID        string       `json:"serverGuid,omitempty"`
	// From the anonymous NTLM challenge.
	NetBIOSComputer string `json:"netbiosComputer,omitempty"`
	NetBIOSDomain   string `json:"netbiosDomain,omitempty"`
	DNSComputer     string `json:"dnsComputer,omitempty"`
	DNSDomain       string `json:"dnsDomain,omitempty"`
	OSVersion       string `json:"osVersion,omitempty"`
	Error           string `json:"error,omitempty"`
}

// KerberosEtype is one Kerberos encryption type and whether the KDC accepts it.
type KerberosEtype struct {
	ID        int     `json:"id"`
	Name      string  `json:"name"`
	Supported bool    `json:"supported"`
	Strength  string  `json:"strength"`
	Quantum   Quantum `json:"quantum,omitempty"`
	Note      string  `json:"note,omitempty"`
}

// KerberosResult describes a KDC.
type KerberosResult struct {
	Realm     string `json:"realm"`
	Principal string `json:"principal"`
	Transport string `json:"transport"` // tcp / udp
	// PrincipalStatus: "exists (pre-auth required)", "unknown", "no pre-auth (AS-REP roastable)", "disabled"…
	PrincipalStatus string          `json:"principalStatus,omitempty"`
	PreauthRequired *bool           `json:"preauthRequired,omitempty"`
	Etypes          []KerberosEtype `json:"etypes,omitempty"`
	// PreauthEtypes are the etypes the KDC offered in PA-ETYPE-INFO2 for
	// the principal (its stored keys).
	PreauthEtypes []string `json:"preauthEtypes,omitempty"`
	Salt          string   `json:"salt,omitempty"`
	ClockSkew     string   `json:"clockSkew,omitempty"` // KDC time minus local time
	ServerTime    string   `json:"serverTime,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// SNMPResult describes an SNMP agent (UDP 161).
type SNMPResult struct {
	// SNMPv3 engine discovery (RFC 3414 §4), unauthenticated.
	V3               bool   `json:"v3"`
	EngineID         string `json:"engineId,omitempty"` // hex
	EngineEnterprise string `json:"engineEnterprise,omitempty"`
	EngineFormat     string `json:"engineFormat,omitempty"` // MAC / IPv4 / text …
	EngineData       string `json:"engineData,omitempty"`   // decoded MAC/IP/text
	EngineBoots      int    `json:"engineBoots,omitempty"`
	EngineUptime     string `json:"engineUptime,omitempty"`
	// Community strings that were accepted for read access.
	V1Communities  []string `json:"v1Communities,omitempty"`
	V2cCommunities []string `json:"v2cCommunities,omitempty"`
	SysDescr       string   `json:"sysDescr,omitempty"`
	Error          string   `json:"error,omitempty"`
}

// OpenVPNResult describes an OpenVPN server's control channel.
type OpenVPNResult struct {
	Transport string `json:"transport"` // udp / tcp
	// Responded: the server answered an unauthenticated
	// P_CONTROL_HARD_RESET_CLIENT_V2.
	Responded bool `json:"responded"`
	// HMACFirewall: no answer, consistent with tls-auth / tls-crypt
	// (an HMAC-protected control channel) — or a filtered port.
	HMACFirewall bool   `json:"hmacFirewall"`
	TLSScanned   bool   `json:"tlsScanned"` // TLS analysis ran through the control channel
	Error        string `json:"error,omitempty"`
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

	TLS       *TLSResult       `json:"tls,omitempty"`
	SSH       *SSHResult       `json:"ssh,omitempty"`
	RDP       *RDPResult       `json:"rdp,omitempty"`
	IKE       *IKEResult       `json:"ike,omitempty"`
	DNS       *DNSResult       `json:"dns,omitempty"`
	SMB       *SMBResult       `json:"smb,omitempty"`
	KRB       *KerberosResult  `json:"kerberos,omitempty"`
	SNMP      *SNMPResult      `json:"snmp,omitempty"`
	OpenVPN   *OpenVPNResult   `json:"openvpn,omitempty"`
	WireGuard *WireGuardResult `json:"wireguard,omitempty"`
	QUIC      *QUICResult      `json:"quic,omitempty"`
	NTS       *NTSResult       `json:"nts,omitempty"`
	IPMI      *IPMIResult      `json:"ipmi,omitempty"`
	VNC       *VNCResult       `json:"vnc,omitempty"`
	LDAP      *LDAPResult      `json:"ldap,omitempty"`
	MSSQL     *MSSQLResult     `json:"mssql,omitempty"`
	RadSec    *RadSecResult    `json:"radsec,omitempty"`
	MongoDB   *MongoDBResult   `json:"mongodb,omitempty"`
	Redis     *RedisResult     `json:"redis,omitempty"`
	CAA       *CAAResult       `json:"caa,omitempty"`
	DANE      *DANEResult      `json:"dane,omitempty"`

	// Service is the well-known service name for the port ("https").
	Service string `json:"service,omitempty"`
	// TLSVersion is the newest protocol version the service accepts.
	TLSVersion string `json:"tlsVersion,omitempty"`
	// CertExpiry/CertDaysLeft describe the earliest-expiring served leaf
	// certificate (or SSH host certificate).
	CertExpiry   *time.Time `json:"certExpiry,omitempty"`
	CertDaysLeft *int       `json:"certDaysLeft,omitempty"`

	Quantum *QuantumSummary `json:"quantum,omitempty"`
	Grade   string          `json:"grade,omitempty"`
	// GradeIfTrusted is the grade ignoring trust/name issues when Grade is
	// "T" (untrusted) or "M" (name mismatch), as SSL Labs reports it.
	GradeIfTrusted string `json:"gradeIfTrusted,omitempty"`
	// GradeCaps explains every rule that limited the grade.
	GradeCaps []string  `json:"gradeCaps,omitempty"`
	Findings  []Finding `json:"findings,omitempty"`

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
	Mail     []MailPolicy    `json:"mail,omitempty"`
	// Stats are aggregate counters, filled by Finalize.
	Stats *Stats `json:"stats,omitempty"`
}

// Stats aggregates a run for summaries.
type Stats struct {
	Services      int            `json:"services"`
	ByProtocol    map[string]int `json:"byProtocol"`   // tls / ssh / closed / unknown
	ByTLSVersion  map[string]int `json:"byTlsVersion"` // services accepting each version
	ByBestTLS     map[string]int `json:"byBestTls"`    // services whose newest version is X
	ByGrade       map[string]int `json:"byGrade"`
	BySeverity    map[string]int `json:"bySeverity"` // findings, all sources
	PQKeyExchange int            `json:"pqKeyExchange"`
	PQApplicable  int            `json:"pqApplicable"` // services with a rated key exchange
	Vulnerable    map[string]int `json:"vulnerable"`   // vulnerability name -> services
	Expired       int            `json:"expired"`
	ExpiringSoon  int            `json:"expiringSoon"` // certificates with a soft-limit warning
}

// Finalize computes Stats.
func (r *ScanResult) Finalize() {
	st := &Stats{ByProtocol: map[string]int{}, ByTLSVersion: map[string]int{}, ByBestTLS: map[string]int{},
		ByGrade: map[string]int{}, BySeverity: map[string]int{}, Vulnerable: map[string]int{}}
	for _, s := range r.Services {
		st.Services++
		st.ByProtocol[s.Protocol]++
		if s.Grade != "" {
			st.ByGrade[s.Grade]++
		}
		if s.TLSVersion != "" {
			st.ByBestTLS[s.TLSVersion]++
		}
		if s.TLS != nil {
			for _, p := range s.TLS.Protocols {
				if p.Supported {
					st.ByTLSVersion[p.Name]++
				}
			}
			for _, v := range s.TLS.Vulnerabilities {
				if v.Status == VulnVulnerable {
					st.Vulnerable[v.Name]++
				}
			}
		}
		if s.Quantum != nil && s.Quantum.KeyExchange != "" {
			st.PQApplicable++
			if s.Quantum.KeyExchange != QuantumVulnerable {
				st.PQKeyExchange++
			}
		}
		if s.CertDaysLeft != nil && *s.CertDaysLeft < 0 {
			st.Expired++
		}
	}
	for _, f := range r.AllFindings() {
		st.BySeverity[string(f.Severity)]++
		if f.Category == "expiry" && f.Severity != SevCritical && f.Severity != SevOK && f.Severity != SevInfo {
			st.ExpiringSoon++
		}
	}
	for _, fr := range r.Files {
		for _, it := range fr.Items {
			if it.DaysLeft != nil && *it.DaysLeft < 0 {
				st.Expired++
			}
		}
	}
	r.Stats = st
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
	for _, m := range r.Mail {
		for _, f := range m.Findings {
			out = append(out, LocatedFinding{Location: "mail:" + m.Domain, Finding: f})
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

// SortServices orders services by key: host, port, protocol, grade, tls
// (newest version), expiry (days left), severity (worst finding) or
// duration. desc reverses the order. Ties fall back to host and port.
func SortServices(s []ServiceResult, key string, desc bool) {
	gradeRank := map[string]int{"A+": 0, "A": 1, "A-": 2, "B": 3, "C": 4, "D": 5, "E": 6, "F": 7, "M": 8, "T": 9, "": 10}
	verRank := map[string]int{"TLS 1.3": 0, "TLS 1.2": 1, "TLS 1.1": 2, "TLS 1.0": 3, "SSLv3": 4, "SSLv2": 5, "": 6}
	days := func(x ServiceResult) int {
		if x.CertDaysLeft == nil {
			return 1 << 30
		}
		return *x.CertDaysLeft
	}
	cmp := func(a, b ServiceResult) int {
		switch key {
		case "host":
			if c := strings.Compare(a.Host, b.Host); c != 0 {
				return c
			}
			return a.Port - b.Port
		case "port":
			return a.Port - b.Port
		case "protocol":
			return strings.Compare(a.Protocol, b.Protocol)
		case "grade":
			return gradeRank[a.Grade] - gradeRank[b.Grade]
		case "tls", "version":
			return verRank[a.TLSVersion] - verRank[b.TLSVersion]
		case "expiry":
			return days(a) - days(b)
		case "severity":
			return WorstSeverity(b.Findings).Rank() - WorstSeverity(a.Findings).Rank()
		}
		return 0
	}
	sort.SliceStable(s, func(i, j int) bool {
		c := cmp(s[i], s[j])
		if c == 0 {
			if s[i].Host != s[j].Host {
				return s[i].Host < s[j].Host
			}
			return s[i].Port < s[j].Port
		}
		if desc {
			return c > 0
		}
		return c < 0
	})
}

// SortKeys lists the keys SortServices understands.
var SortKeys = []string{"host", "port", "protocol", "grade", "tls", "expiry", "severity"}

// WireGuardResult is a WireGuard endpoint check.
type WireGuardResult struct {
	// State is "closed", "open|filtered" (no config, silence), "handshake
	// ok", "bad response" or "no response" (config given, silence).
	State         string `json:"state"`
	Authenticated bool   `json:"authenticated,omitempty"` // a client config was used
	HandshakeOK   bool   `json:"handshakeOk,omitempty"`
	PSK           bool   `json:"psk,omitempty"`
	CookieReply   bool   `json:"cookieReply,omitempty"`
	PeerKey       string `json:"peerKey,omitempty"`
	Error         string `json:"error,omitempty"`
}

// QUICResult is a QUIC (HTTP/3) endpoint check. The TLS 1.3 details and the
// certificate chain are in ServiceResult.TLS.
type QUICResult struct {
	Versions        []string          `json:"versions,omitempty"` // from Version Negotiation
	Handshake       bool              `json:"handshake"`
	ALPN            string            `json:"alpn,omitempty"`
	Retry           bool              `json:"retry,omitempty"` // address validation via Retry
	TransportParams map[string]string `json:"transportParameters,omitempty"`
	Error           string            `json:"error,omitempty"`
}

// NTSResult is a Network Time Security key-establishment (NTS-KE) check.
// The TLS details are in ServiceResult.TLS.
type NTSResult struct {
	NextProtocols []string `json:"nextProtocols,omitempty"`
	AEAD          string   `json:"aead,omitempty"`          // negotiated
	AEADSupported []string `json:"aeadSupported,omitempty"` // accepted when offered alone
	Cookies       int      `json:"cookies"`
	CookieSize    int      `json:"cookieSize,omitempty"`
	NTPServer     string   `json:"ntpServer,omitempty"` // server negotiation record
	NTPPort       int      `json:"ntpPort,omitempty"`
	Warning       string   `json:"warning,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// IPMIResult is what an IPMI BMC advertises in Get Channel Authentication
// Capabilities (no session is opened).
type IPMIResult struct {
	Channel                int      `json:"channel"`
	IPMI15                 bool     `json:"ipmi15"`
	IPMI20                 bool     `json:"ipmi20"`
	AuthTypes              []string `json:"authTypes,omitempty"` // IPMI 1.5: none, MD2, MD5, password, OEM
	AnonymousLogin         bool     `json:"anonymousLogin,omitempty"`
	NullUsers              bool     `json:"nullUsers,omitempty"`
	NonNullUsers           bool     `json:"nonNullUsers,omitempty"`
	UserAuthDisabled       bool     `json:"userAuthDisabled,omitempty"`
	PerMessageAuthDisabled bool     `json:"perMessageAuthDisabled,omitempty"`
	KGSet                  bool     `json:"kgSet,omitempty"` // BMC key (KG) is non-zero
	OEMID                  int      `json:"oemId,omitempty"`
	Vendor                 string   `json:"vendor,omitempty"`
}

// VNCResult is what a VNC (RFB) server offers before authentication.
type VNCResult struct {
	Version  string        `json:"version"`
	Security []VNCSecurity `json:"security,omitempty"`
	Error    string        `json:"error,omitempty"` // server's failure reason
}

// VNCSecurity is one offered security type (or VeNCrypt subtype).
type VNCSecurity struct {
	ID     int    `json:"id"`
	Name   string `json:"name"`
	Rating string `json:"rating"` // no authentication, weak, unencrypted, anonymous TLS, certificate TLS, proprietary encryption
}

// LDAPResult is an LDAP server's rootDSE and anonymous-bind behaviour.
type LDAPResult struct {
	OverTLS         bool     `json:"overTls,omitempty"` // queried over LDAPS
	RootDSE         bool     `json:"rootDse"`
	Versions        []string `json:"versions,omitempty"`
	SASLMechanisms  []string `json:"saslMechanisms,omitempty"`
	StartTLS        bool     `json:"startTls,omitempty"` // advertised extension
	NamingContexts  []string `json:"namingContexts,omitempty"`
	Vendor          string   `json:"vendor,omitempty"`
	ActiveDirectory bool     `json:"activeDirectory,omitempty"`
	DomainLevel     string   `json:"domainLevel,omitempty"`
	ForestLevel     string   `json:"forestLevel,omitempty"`
	DCLevel         string   `json:"dcLevel,omitempty"`
	DNSHostName     string   `json:"dnsHostName,omitempty"`
	AnonymousBind   string   `json:"anonymousBind,omitempty"` // "accepted" or the result code
	Error           string   `json:"error,omitempty"`
}

// MSSQLResult is SQL Server's PRELOGIN answer (TLS details are in TLS).
type MSSQLResult struct {
	Version        string `json:"version,omitempty"`
	Product        string `json:"product,omitempty"`
	Major          int    `json:"major,omitempty"`
	Encryption     string `json:"encryption,omitempty"`
	EncryptionCode int    `json:"encryptionCode"`
	MARS           bool   `json:"mars,omitempty"`
	TDS8           bool   `json:"tds8,omitempty"`       // TLS-first TDS 8.0 (strict) accepted
	StrictOnly     bool   `json:"strictOnly,omitempty"` // no clear-text PRELOGIN: strict encryption enforced
	TLSScanned     bool   `json:"tlsScanned,omitempty"`
	Error          string `json:"error,omitempty"`
}

// RadSecResult is a RADIUS/TLS (RFC 6614) check; TLS details are in TLS.
type RadSecResult struct {
	ClientCertRequested bool     `json:"clientCertRequested"`
	AcceptableCAs       []string `json:"acceptableCas,omitempty"`
	RADIUS11            bool     `json:"radius11,omitempty"` // ALPN radius/1.1 (RFC 9765)
	Error               string   `json:"error,omitempty"`
}

// MongoDBResult is a MongoDB transport and access check.
type MongoDBResult struct {
	TLS                 bool     `json:"tls"`       // TLS handshake accepted
	Plaintext           bool     `json:"plaintext"` // unencrypted connections accepted
	ClientCertRequested bool     `json:"clientCertRequested,omitempty"`
	MaxWireVersion      int      `json:"maxWireVersion,omitempty"`
	Version             string   `json:"version,omitempty"` // release estimated from the wire version
	ReplicaSet          string   `json:"replicaSet,omitempty"`
	Mongos              bool     `json:"mongos,omitempty"`
	Compression         []string `json:"compression,omitempty"`
	// AuthRequired: listDatabases refused without credentials (over TLS
	// when TLS works, else unencrypted). PlainAuthRequired is the same over
	// an unencrypted connection.
	AuthRequired      *bool  `json:"authRequired,omitempty"`
	PlainAuthRequired *bool  `json:"plainAuthRequired,omitempty"`
	AuthError         string `json:"authError,omitempty"`
	Databases         int    `json:"databases,omitempty"` // count only, when readable without auth
	Error             string `json:"error,omitempty"`
}

// RedisResult is a Redis / Valkey transport and access check.
type RedisResult struct {
	TLS                 bool   `json:"tls"`
	Plaintext           bool   `json:"plaintext"`
	ClientCertRequested bool   `json:"clientCertRequested,omitempty"`
	AuthRequired        *bool  `json:"authRequired,omitempty"`
	ProtectedMode       bool   `json:"protectedMode,omitempty"`
	Server              string `json:"server,omitempty"` // Redis or Valkey
	Version             string `json:"version,omitempty"`
	Mode                string `json:"mode,omitempty"` // standalone, cluster, sentinel
	Reply               string `json:"reply,omitempty"`
	Error               string `json:"error,omitempty"`
}

// CAAResult is the relevant CAA record set (RFC 8659) of a host name.
type CAAResult struct {
	Name    string      `json:"name"`
	Found   bool        `json:"found"`
	FoundAt string      `json:"foundAt,omitempty"` // the name that holds the set (tree climbing)
	DNSSEC  bool        `json:"dnssec,omitempty"`  // resolver set AD
	Records []CAARecord `json:"records,omitempty"`
	// IssuerDomains are the CAA identifiers of the CA that issued the
	// served certificate; Authorized says whether the set allows it.
	IssuerDomains []string `json:"issuerDomains,omitempty"`
	Authorized    *bool    `json:"authorized,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// CAARecord is one CAA property.
type CAARecord struct {
	Critical bool   `json:"critical,omitempty"`
	Tag      string `json:"tag"`
	Value    string `json:"value"`
}

// DANEResult is the TLSA record set (RFC 6698) of a TLS endpoint.
type DANEResult struct {
	Name    string       `json:"name"`
	DNSSEC  bool         `json:"dnssec,omitempty"`
	Records []TLSARecord `json:"records,omitempty"`
	Matched bool         `json:"matched,omitempty"` // at least one record matches the served chain
	Error   string       `json:"error,omitempty"`
}

// TLSARecord is one TLSA record and whether it matches.
type TLSARecord struct {
	Usage        int    `json:"usage"`
	Selector     int    `json:"selector"`
	MatchingType int    `json:"matchingType"`
	Data         string `json:"data"`
	Matches      bool   `json:"matches"`
}

// RevocationResult is the live revocation status of a served certificate.
type RevocationResult struct {
	OCSP        *OCSPCheck `json:"ocsp,omitempty"`
	CRL         *CRLCheck  `json:"crl,omitempty"`
	MustStaple  bool       `json:"mustStaple,omitempty"`  // TLS Feature status_request
	Stapled     bool       `json:"stapled,omitempty"`     // OCSP response stapled in TLS
	IssuerKnown bool       `json:"issuerKnown,omitempty"` // issuer certificate available (needed for both checks)
}

// OCSPCheck is one OCSP query.
type OCSPCheck struct {
	URL            string     `json:"url"`
	Status         string     `json:"status,omitempty"` // good, revoked, unknown
	ProducedAt     time.Time  `json:"producedAt,omitempty"`
	ThisUpdate     time.Time  `json:"thisUpdate,omitempty"`
	NextUpdate     *time.Time `json:"nextUpdate,omitempty"`
	RevokedAt      *time.Time `json:"revokedAt,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	Signer         string     `json:"signer,omitempty"` // issuer or delegated responder
	SignatureValid bool       `json:"signatureValid,omitempty"`
	SignatureError string     `json:"signatureError,omitempty"`
	ResponseMs     int        `json:"responseMs,omitempty"`
	Error          string     `json:"error,omitempty"`
}

// CRLCheck is one CRL download.
type CRLCheck struct {
	URL            string     `json:"url"`
	Size           int        `json:"size,omitempty"`
	Entries        int        `json:"entries,omitempty"`
	ThisUpdate     time.Time  `json:"thisUpdate,omitempty"`
	NextUpdate     *time.Time `json:"nextUpdate,omitempty"`
	SignatureValid bool       `json:"signatureValid,omitempty"`
	SignatureError string     `json:"signatureError,omitempty"`
	Revoked        bool       `json:"revoked,omitempty"`
	RevokedAt      *time.Time `json:"revokedAt,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	FetchMs        int        `json:"fetchMs,omitempty"`
	Error          string     `json:"error,omitempty"`
}

// CTResult is Certificate Transparency information for a leaf.
type CTResult struct {
	Embedded     int       `json:"embedded"`     // SCTs in the certificate
	TLSExtension int       `json:"tlsExtension"` // SCTs in the TLS handshake
	Logs         []string  `json:"logs,omitempty"`
	LifetimeDays int       `json:"lifetimeDays"`
	Required     int       `json:"required"` // SCTs required by Chrome/Apple policy
	Search       *CTSearch `json:"search,omitempty"`
}

// CTSearch is recent issuance for a domain found in CT logs (crt.sh).
type CTSearch struct {
	Domain  string     `json:"domain"`
	Days    int        `json:"days"`
	Total   int        `json:"total"`
	Issuers []CTIssuer `json:"issuers,omitempty"`
	Error   string     `json:"error,omitempty"`
}

// CTIssuer counts certificates per issuer.
type CTIssuer struct {
	Issuer string `json:"issuer"`
	Count  int    `json:"count"`
}
