package certinfo

import (
	"encoding/asn1"
	"strings"

	"github.com/rom/qcertchecker/internal/model"
)

// algInfo describes a public-key or signature algorithm OID.
type algInfo struct {
	Name    string
	Family  string // RSA, EC, EdDSA, DSA, DH, GOST, PQC, Composite
	Quantum model.Quantum
	// Security is the (claimed) classical security level in bits, for
	// algorithms whose strength does not depend on a parameter.
	Security int
	// Hash used by a signature algorithm, when fixed by the OID.
	Hash string
}

var (
	qv = model.QuantumVulnerable
	qs = model.QuantumSafe
	qh = model.QuantumHybrid
)

// keyOIDs maps SubjectPublicKeyInfo algorithm OIDs.
var keyOIDs = map[string]algInfo{
	"1.2.840.113549.1.1.1":  {Name: "RSA", Family: "RSA", Quantum: qv},
	"1.2.840.113549.1.1.10": {Name: "RSA-PSS", Family: "RSA", Quantum: qv},
	"1.2.840.113549.1.1.7":  {Name: "RSA-OAEP", Family: "RSA", Quantum: qv},
	"1.2.840.10045.2.1":     {Name: "ECDSA", Family: "EC", Quantum: qv},
	"1.3.132.1.12":          {Name: "ECDH", Family: "EC", Quantum: qv},
	"1.2.840.10040.4.1":     {Name: "DSA", Family: "DSA", Quantum: qv},
	"1.2.840.10046.2.1":     {Name: "DH", Family: "DH", Quantum: qv},
	"1.3.101.112":           {Name: "Ed25519", Family: "EdDSA", Quantum: qv, Security: 128},
	"1.3.101.113":           {Name: "Ed448", Family: "EdDSA", Quantum: qv, Security: 224},
	"1.3.101.110":           {Name: "X25519", Family: "EC", Quantum: qv, Security: 128},
	"1.3.101.111":           {Name: "X448", Family: "EC", Quantum: qv, Security: 224},
	"1.2.156.10197.1.301":   {Name: "SM2", Family: "EC", Quantum: qv, Security: 128},
	"1.2.643.7.1.1.1.1":     {Name: "GOST R 34.10-2012 (256)", Family: "GOST", Quantum: qv, Security: 128},
	"1.2.643.7.1.1.1.2":     {Name: "GOST R 34.10-2012 (512)", Family: "GOST", Quantum: qv, Security: 256},
	"1.2.643.2.2.19":        {Name: "GOST R 34.10-2001", Family: "GOST", Quantum: qv, Security: 128},
}

// sigOIDs maps signature algorithm OIDs.
var sigOIDs = map[string]algInfo{
	"1.2.840.113549.1.1.2":    {Name: "MD2-RSA", Family: "RSA", Quantum: qv, Hash: "MD2"},
	"1.2.840.113549.1.1.3":    {Name: "MD4-RSA", Family: "RSA", Quantum: qv, Hash: "MD4"},
	"1.2.840.113549.1.1.4":    {Name: "MD5-RSA", Family: "RSA", Quantum: qv, Hash: "MD5"},
	"1.2.840.113549.1.1.5":    {Name: "SHA1-RSA", Family: "RSA", Quantum: qv, Hash: "SHA-1"},
	"1.2.840.113549.1.1.11":   {Name: "SHA256-RSA", Family: "RSA", Quantum: qv, Hash: "SHA-256"},
	"1.2.840.113549.1.1.12":   {Name: "SHA384-RSA", Family: "RSA", Quantum: qv, Hash: "SHA-384"},
	"1.2.840.113549.1.1.13":   {Name: "SHA512-RSA", Family: "RSA", Quantum: qv, Hash: "SHA-512"},
	"1.2.840.113549.1.1.14":   {Name: "SHA224-RSA", Family: "RSA", Quantum: qv, Hash: "SHA-224"},
	"1.2.840.113549.1.1.10":   {Name: "RSASSA-PSS", Family: "RSA", Quantum: qv},
	"1.3.14.3.2.29":           {Name: "SHA1-RSA (OIW)", Family: "RSA", Quantum: qv, Hash: "SHA-1"},
	"2.16.840.1.101.3.4.3.13": {Name: "SHA3-224-RSA", Family: "RSA", Quantum: qv, Hash: "SHA3-224"},
	"2.16.840.1.101.3.4.3.14": {Name: "SHA3-256-RSA", Family: "RSA", Quantum: qv, Hash: "SHA3-256"},
	"2.16.840.1.101.3.4.3.15": {Name: "SHA3-384-RSA", Family: "RSA", Quantum: qv, Hash: "SHA3-384"},
	"2.16.840.1.101.3.4.3.16": {Name: "SHA3-512-RSA", Family: "RSA", Quantum: qv, Hash: "SHA3-512"},
	"1.2.840.10045.4.1":       {Name: "ECDSA-SHA1", Family: "EC", Quantum: qv, Hash: "SHA-1"},
	"1.2.840.10045.4.3.1":     {Name: "ECDSA-SHA224", Family: "EC", Quantum: qv, Hash: "SHA-224"},
	"1.2.840.10045.4.3.2":     {Name: "ECDSA-SHA256", Family: "EC", Quantum: qv, Hash: "SHA-256"},
	"1.2.840.10045.4.3.3":     {Name: "ECDSA-SHA384", Family: "EC", Quantum: qv, Hash: "SHA-384"},
	"1.2.840.10045.4.3.4":     {Name: "ECDSA-SHA512", Family: "EC", Quantum: qv, Hash: "SHA-512"},
	"2.16.840.1.101.3.4.3.9":  {Name: "ECDSA-SHA3-224", Family: "EC", Quantum: qv, Hash: "SHA3-224"},
	"2.16.840.1.101.3.4.3.10": {Name: "ECDSA-SHA3-256", Family: "EC", Quantum: qv, Hash: "SHA3-256"},
	"2.16.840.1.101.3.4.3.11": {Name: "ECDSA-SHA3-384", Family: "EC", Quantum: qv, Hash: "SHA3-384"},
	"2.16.840.1.101.3.4.3.12": {Name: "ECDSA-SHA3-512", Family: "EC", Quantum: qv, Hash: "SHA3-512"},
	"1.2.840.10040.4.3":       {Name: "DSA-SHA1", Family: "DSA", Quantum: qv, Hash: "SHA-1"},
	"2.16.840.1.101.3.4.3.1":  {Name: "DSA-SHA224", Family: "DSA", Quantum: qv, Hash: "SHA-224"},
	"2.16.840.1.101.3.4.3.2":  {Name: "DSA-SHA256", Family: "DSA", Quantum: qv, Hash: "SHA-256"},
	"1.3.101.112":             {Name: "Ed25519", Family: "EdDSA", Quantum: qv, Hash: "SHA-512"},
	"1.3.101.113":             {Name: "Ed448", Family: "EdDSA", Quantum: qv, Hash: "SHAKE256"},
	"1.2.156.10197.1.501":     {Name: "SM2-SM3", Family: "EC", Quantum: qv, Hash: "SM3"},
	"1.2.643.7.1.1.3.2":       {Name: "GOST R 34.10-2012 (256) / Streebog-256", Family: "GOST", Quantum: qv, Hash: "Streebog-256"},
	"1.2.643.7.1.1.3.3":       {Name: "GOST R 34.10-2012 (512) / Streebog-512", Family: "GOST", Quantum: qv, Hash: "Streebog-512"},
}

// pqOIDs are post-quantum and composite algorithms; valid both as key and as
// signature algorithm identifiers.
var pqOIDs = map[string]algInfo{
	// FIPS 204 ML-DSA.
	"2.16.840.1.101.3.4.3.17": {Name: "ML-DSA-44", Family: "PQC", Quantum: qs, Security: 128},
	"2.16.840.1.101.3.4.3.18": {Name: "ML-DSA-65", Family: "PQC", Quantum: qs, Security: 192},
	"2.16.840.1.101.3.4.3.19": {Name: "ML-DSA-87", Family: "PQC", Quantum: qs, Security: 256},
	// FIPS 205 SLH-DSA.
	"2.16.840.1.101.3.4.3.20": {Name: "SLH-DSA-SHA2-128s", Family: "PQC", Quantum: qs, Security: 128},
	"2.16.840.1.101.3.4.3.21": {Name: "SLH-DSA-SHA2-128f", Family: "PQC", Quantum: qs, Security: 128},
	"2.16.840.1.101.3.4.3.22": {Name: "SLH-DSA-SHA2-192s", Family: "PQC", Quantum: qs, Security: 192},
	"2.16.840.1.101.3.4.3.23": {Name: "SLH-DSA-SHA2-192f", Family: "PQC", Quantum: qs, Security: 192},
	"2.16.840.1.101.3.4.3.24": {Name: "SLH-DSA-SHA2-256s", Family: "PQC", Quantum: qs, Security: 256},
	"2.16.840.1.101.3.4.3.25": {Name: "SLH-DSA-SHA2-256f", Family: "PQC", Quantum: qs, Security: 256},
	"2.16.840.1.101.3.4.3.26": {Name: "SLH-DSA-SHAKE-128s", Family: "PQC", Quantum: qs, Security: 128},
	"2.16.840.1.101.3.4.3.27": {Name: "SLH-DSA-SHAKE-128f", Family: "PQC", Quantum: qs, Security: 128},
	"2.16.840.1.101.3.4.3.28": {Name: "SLH-DSA-SHAKE-192s", Family: "PQC", Quantum: qs, Security: 192},
	"2.16.840.1.101.3.4.3.29": {Name: "SLH-DSA-SHAKE-192f", Family: "PQC", Quantum: qs, Security: 192},
	"2.16.840.1.101.3.4.3.30": {Name: "SLH-DSA-SHAKE-256s", Family: "PQC", Quantum: qs, Security: 256},
	"2.16.840.1.101.3.4.3.31": {Name: "SLH-DSA-SHAKE-256f", Family: "PQC", Quantum: qs, Security: 256},
	// Pre-hash variants.
	"2.16.840.1.101.3.4.3.32": {Name: "HashML-DSA-44-SHA512", Family: "PQC", Quantum: qs, Security: 128},
	"2.16.840.1.101.3.4.3.33": {Name: "HashML-DSA-65-SHA512", Family: "PQC", Quantum: qs, Security: 192},
	"2.16.840.1.101.3.4.3.34": {Name: "HashML-DSA-87-SHA512", Family: "PQC", Quantum: qs, Security: 256},
	// FIPS 203 ML-KEM (end-entity KEM certificates).
	"2.16.840.1.101.3.4.4.1": {Name: "ML-KEM-512", Family: "PQC", Quantum: qs, Security: 128},
	"2.16.840.1.101.3.4.4.2": {Name: "ML-KEM-768", Family: "PQC", Quantum: qs, Security: 192},
	"2.16.840.1.101.3.4.4.3": {Name: "ML-KEM-1024", Family: "PQC", Quantum: qs, Security: 256},
	// Composite ML-DSA (draft-ietf-lamps-pq-composite-sigs).
	"1.3.6.1.5.5.7.6.37": {Name: "Composite ML-DSA-44 + RSA2048-PSS", Family: "Composite", Quantum: qh, Security: 112},
	"1.3.6.1.5.5.7.6.38": {Name: "Composite ML-DSA-44 + RSA2048-PKCS15", Family: "Composite", Quantum: qh, Security: 112},
	"1.3.6.1.5.5.7.6.39": {Name: "Composite ML-DSA-44 + Ed25519", Family: "Composite", Quantum: qh, Security: 128},
	"1.3.6.1.5.5.7.6.40": {Name: "Composite ML-DSA-44 + ECDSA-P256", Family: "Composite", Quantum: qh, Security: 128},
	"1.3.6.1.5.5.7.6.41": {Name: "Composite ML-DSA-65 + RSA3072-PSS", Family: "Composite", Quantum: qh, Security: 128},
	"1.3.6.1.5.5.7.6.42": {Name: "Composite ML-DSA-65 + RSA3072-PKCS15", Family: "Composite", Quantum: qh, Security: 128},
	"1.3.6.1.5.5.7.6.43": {Name: "Composite ML-DSA-65 + RSA4096-PSS", Family: "Composite", Quantum: qh, Security: 128},
	"1.3.6.1.5.5.7.6.44": {Name: "Composite ML-DSA-65 + RSA4096-PKCS15", Family: "Composite", Quantum: qh, Security: 128},
	"1.3.6.1.5.5.7.6.45": {Name: "Composite ML-DSA-65 + ECDSA-P256", Family: "Composite", Quantum: qh, Security: 128},
	"1.3.6.1.5.5.7.6.46": {Name: "Composite ML-DSA-65 + ECDSA-P384", Family: "Composite", Quantum: qh, Security: 192},
	"1.3.6.1.5.5.7.6.47": {Name: "Composite ML-DSA-65 + ECDSA-brainpoolP256r1", Family: "Composite", Quantum: qh, Security: 128},
	"1.3.6.1.5.5.7.6.48": {Name: "Composite ML-DSA-65 + Ed25519", Family: "Composite", Quantum: qh, Security: 128},
	"1.3.6.1.5.5.7.6.49": {Name: "Composite ML-DSA-87 + ECDSA-P384", Family: "Composite", Quantum: qh, Security: 192},
	"1.3.6.1.5.5.7.6.50": {Name: "Composite ML-DSA-87 + ECDSA-brainpoolP384r1", Family: "Composite", Quantum: qh, Security: 192},
	"1.3.6.1.5.5.7.6.51": {Name: "Composite ML-DSA-87 + Ed448", Family: "Composite", Quantum: qh, Security: 224},
	"1.3.6.1.5.5.7.6.52": {Name: "Composite ML-DSA-87 + RSA3072-PSS", Family: "Composite", Quantum: qh, Security: 128},
	"1.3.6.1.5.5.7.6.53": {Name: "Composite ML-DSA-87 + RSA4096-PSS", Family: "Composite", Quantum: qh, Security: 128},
	"1.3.6.1.5.5.7.6.54": {Name: "Composite ML-DSA-87 + ECDSA-P521", Family: "Composite", Quantum: qh, Security: 256},
	// Open Quantum Safe / round-3 experimental OIDs still seen in test PKIs.
	"1.3.6.1.4.1.2.267.7.4.4":  {Name: "Dilithium2 (round 3)", Family: "PQC", Quantum: qs, Security: 128},
	"1.3.6.1.4.1.2.267.7.6.5":  {Name: "Dilithium3 (round 3)", Family: "PQC", Quantum: qs, Security: 192},
	"1.3.6.1.4.1.2.267.7.8.7":  {Name: "Dilithium5 (round 3)", Family: "PQC", Quantum: qs, Security: 256},
	"1.3.6.1.4.1.2.267.12.4.4": {Name: "Dilithium2 (round 3.1)", Family: "PQC", Quantum: qs, Security: 128},
	"1.3.6.1.4.1.2.267.12.6.5": {Name: "Dilithium3 (round 3.1)", Family: "PQC", Quantum: qs, Security: 192},
	"1.3.6.1.4.1.2.267.12.8.7": {Name: "Dilithium5 (round 3.1)", Family: "PQC", Quantum: qs, Security: 256},
	"1.3.9999.3.6":             {Name: "Falcon-512 (OQS)", Family: "PQC", Quantum: qs, Security: 128},
	"1.3.9999.3.9":             {Name: "Falcon-1024 (OQS)", Family: "PQC", Quantum: qs, Security: 256},
	"1.3.9999.3.11":            {Name: "Falcon-padded-512 (OQS)", Family: "PQC", Quantum: qs, Security: 128},
	"1.3.9999.3.12":            {Name: "Falcon-padded-1024 (OQS)", Family: "PQC", Quantum: qs, Security: 256},
}

// curveOIDs maps named-curve OIDs (EC parameters).
var curveOIDs = map[string]struct {
	Name string
	Bits int
}{
	"1.2.840.10045.3.1.1":   {"P-192", 192},
	"1.3.132.0.33":          {"P-224", 224},
	"1.2.840.10045.3.1.7":   {"P-256", 256},
	"1.3.132.0.34":          {"P-384", 384},
	"1.3.132.0.35":          {"P-521", 521},
	"1.3.132.0.10":          {"secp256k1", 256},
	"1.3.36.3.3.2.8.1.1.7":  {"brainpoolP256r1", 256},
	"1.3.36.3.3.2.8.1.1.11": {"brainpoolP384r1", 384},
	"1.3.36.3.3.2.8.1.1.13": {"brainpoolP512r1", 512},
	"1.2.156.10197.1.301":   {"SM2", 256},
}

// lookupAlg resolves an OID in the given primary table, then the PQ table,
// then by well-known experimental arcs.
func lookupAlg(primary map[string]algInfo, oid asn1.ObjectIdentifier) (algInfo, bool) {
	s := oid.String()
	if a, ok := primary[s]; ok {
		return a, true
	}
	if a, ok := pqOIDs[s]; ok {
		return a, true
	}
	switch {
	case strings.HasPrefix(s, "1.3.9999."):
		return algInfo{Name: "OQS experimental PQC (" + s + ")", Family: "PQC", Quantum: qs}, true
	case strings.HasPrefix(s, "2.16.840.1.114027.80.8.1."), strings.HasPrefix(s, "2.16.840.1.114027.80.5.1"):
		return algInfo{Name: "Composite (pre-standard draft, " + s + ")", Family: "Composite", Quantum: qh}, true
	case strings.HasPrefix(s, "2.16.840.1.101.3.4.3."), strings.HasPrefix(s, "2.16.840.1.101.3.4.4."):
		return algInfo{Name: "NIST PQC (" + s + ")", Family: "PQC", Quantum: qs}, true
	}
	return algInfo{}, false
}

// ekuNames maps extended-key-usage OIDs that Go does not name.
var ekuNames = map[string]string{
	"1.3.6.1.5.5.7.3.1":        "serverAuth",
	"1.3.6.1.5.5.7.3.2":        "clientAuth",
	"1.3.6.1.5.5.7.3.3":        "codeSigning",
	"1.3.6.1.5.5.7.3.4":        "emailProtection",
	"1.3.6.1.5.5.7.3.8":        "timeStamping",
	"1.3.6.1.5.5.7.3.9":        "OCSPSigning",
	"1.3.6.1.4.1.311.10.3.3":   "msSGC",
	"2.16.840.1.113730.4.1":    "nsSGC",
	"1.3.6.1.4.1.311.20.2.2":   "msSmartcardLogon",
	"1.3.6.1.5.2.3.5":          "pkinitKDC",
	"1.3.6.1.5.5.7.3.17":       "ipsecIKE",
	"1.3.6.1.4.1.11129.2.4.4":  "ctPrecertSigning",
	"1.3.6.1.5.5.7.3.36":       "documentSigning",
	"1.3.6.1.4.1.311.10.3.12":  "msDocumentSigning",
	"1.3.6.1.4.1.311.10.3.4":   "msEFS",
	"1.3.6.1.4.1.311.10.3.4.1": "msEFSRecovery",
}

// extNames gives readable names for common extension OIDs.
var extNames = map[string]string{
	"2.5.29.14":               "subjectKeyIdentifier",
	"2.5.29.15":               "keyUsage",
	"2.5.29.17":               "subjectAltName",
	"2.5.29.18":               "issuerAltName",
	"2.5.29.19":               "basicConstraints",
	"2.5.29.30":               "nameConstraints",
	"2.5.29.31":               "cRLDistributionPoints",
	"2.5.29.32":               "certificatePolicies",
	"2.5.29.35":               "authorityKeyIdentifier",
	"2.5.29.37":               "extKeyUsage",
	"1.3.6.1.5.5.7.1.1":       "authorityInfoAccess",
	"1.3.6.1.5.5.7.1.24":      "tlsFeature (OCSP Must-Staple)",
	"1.3.6.1.4.1.11129.2.4.2": "CT SCT list",
	"1.3.6.1.4.1.11129.2.4.3": "CT precertificate poison",
	"2.5.29.9":                "subjectDirectoryAttributes",
	"2.5.29.36":               "policyConstraints",
	"2.5.29.54":               "inhibitAnyPolicy",
	"2.5.29.72":               "altSignatureAlgorithm (hybrid)",
	"2.5.29.73":               "altSignatureValue (hybrid)",
	"2.5.29.74":               "altSubjectPublicKeyInfo (hybrid)",
	"1.3.6.1.5.5.7.1.3":       "qcStatements",
	"1.3.6.1.5.5.7.48.1.5":    "OCSP noCheck",
}

// policyNames names well-known certificate policy OIDs.
var policyNames = map[string]string{
	"2.23.140.1.1":            "EV",
	"2.23.140.1.2.1":          "DV",
	"2.23.140.1.2.2":          "OV",
	"2.23.140.1.2.3":          "IV",
	"2.5.29.32.0":             "anyPolicy",
	"1.3.6.1.4.1.44947.1.1.1": "ISRG Domain Validated",
}
