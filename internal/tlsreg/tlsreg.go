// Package tlsreg is the TLS registry: protocol versions, cipher suites, named
// groups and signature schemes, with a security classification for each. The
// raw code-point tables are generated from the IANA registries (iana_gen.go);
// the properties of a cipher suite are derived from its IANA name.
package tlsreg

import (
	"fmt"
	"sort"
	"strings"

	"github.com/rom/qcertchecker/internal/model"
)

type ianaEntry struct {
	Name        string
	Recommended string
}

// Protocol versions (wire values).
const (
	VersionSSL2  uint16 = 0x0200
	VersionSSL3  uint16 = 0x0300
	VersionTLS10 uint16 = 0x0301
	VersionTLS11 uint16 = 0x0302
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304
)

// AllVersions lists every protocol version the scanner probes, oldest first.
var AllVersions = []uint16{VersionSSL2, VersionSSL3, VersionTLS10, VersionTLS11, VersionTLS12, VersionTLS13}

// VersionName returns "TLS 1.2" etc.
func VersionName(v uint16) string {
	switch v {
	case VersionSSL2:
		return "SSLv2"
	case VersionSSL3:
		return "SSLv3"
	case VersionTLS10:
		return "TLS 1.0"
	case VersionTLS11:
		return "TLS 1.1"
	case VersionTLS12:
		return "TLS 1.2"
	case VersionTLS13:
		return "TLS 1.3"
	}
	if v>>8 == 0x7f {
		return fmt.Sprintf("TLS 1.3 draft %d", v&0xff)
	}
	return fmt.Sprintf("unknown (0x%04x)", v)
}

// tls13Only holds TLS 1.3-style suites (no key exchange/authentication in the
// name) that cannot be negotiated with TLS 1.2 or older.
var tls13Only = map[uint16]bool{0xC103: true, 0xC104: true, 0xC105: true, 0xC106: true}

// IsTLS13Suite reports whether id is a TLS 1.3 cipher suite.
func IsTLS13Suite(id uint16) bool {
	if tls13Only[id] {
		return true
	}
	e, ok := ianaCipherSuites[id]
	return ok && !strings.Contains(e.Name, "_WITH_")
}

// LegacySuites returns every registered TLS ≤1.2 cipher-suite code point.
func LegacySuites() []uint16 {
	var out []uint16
	for id := range ianaCipherSuites {
		if !IsTLS13Suite(id) && id != 0x0000 {
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// TLS13Suites returns every registered TLS 1.3 cipher-suite code point.
func TLS13Suites() []uint16 {
	var out []uint16
	for id := range ianaCipherSuites {
		if IsTLS13Suite(id) {
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// SuiteName returns the IANA name of a cipher suite.
func SuiteName(id uint16) string {
	if e, ok := ianaCipherSuites[id]; ok {
		return e.Name
	}
	if n, ok := sslv2Ciphers[uint32(id)]; ok {
		return n
	}
	return fmt.Sprintf("UNKNOWN_0x%04X", id)
}

// DescribeSuite fills in the properties and rating of a cipher suite.
func DescribeSuite(id uint16, protocol string) model.CipherSuite {
	name := SuiteName(id)
	cs := model.CipherSuite{Protocol: protocol, ID: id, Name: name}
	describeByName(&cs)
	return cs
}

func describeByName(cs *model.CipherSuite) {
	name := strings.TrimPrefix(strings.TrimPrefix(cs.Name, "TLS_"), "SSL_")
	var kx, rest string
	if i := strings.Index(name, "_WITH_"); i >= 0 {
		kx, rest = name[:i], name[i+6:]
	} else {
		// TLS 1.3 style: key exchange and authentication negotiated separately.
		kx, rest = "", name
		cs.KeyExch, cs.Auth, cs.PFS = "(EC)DHE / KEM", "certificate", true
	}
	if kx != "" {
		cs.KeyExch, cs.Auth = splitKx(kx)
		cs.PFS = strings.HasPrefix(kx, "DHE") || strings.HasPrefix(kx, "ECDHE") || strings.HasSuffix(kx, "_anon") ||
			strings.HasPrefix(kx, "ECCPWD") || strings.HasPrefix(kx, "GOSTR341112")
	}
	cipher, bits, mac, aead := splitCipher(rest)
	cs.Cipher, cs.Bits, cs.MAC, cs.AEAD = cipher, bits, mac, aead

	var notes []string
	strength := "strong"
	worsen := func(s, note string) {
		order := map[string]int{"strong": 0, "acceptable": 1, "weak": 2, "insecure": 3}
		if order[s] > order[strength] {
			strength = s
		}
		if note != "" {
			notes = append(notes, note)
		}
	}
	u := strings.ToUpper(cs.Name)
	switch {
	case strings.Contains(u, "EXPORT"):
		worsen("insecure", "export-grade (FREAK/Logjam)")
	}
	if strings.Contains(u, "ANON") {
		worsen("insecure", "anonymous (no authentication)")
	}
	if kx == "NULL" {
		worsen("insecure", "no key exchange")
	}
	switch {
	case cipher == "NULL":
		worsen("insecure", "no encryption")
	case strings.HasPrefix(cipher, "RC4"):
		worsen("insecure", "RC4 is broken (RFC 7465)")
	case strings.HasPrefix(cipher, "DES") && !strings.HasPrefix(cipher, "DES-EDE"):
		worsen("insecure", "single DES (56-bit or less)")
	case strings.HasPrefix(cipher, "RC2"):
		worsen("insecure", "RC2 40-bit")
	case cipher == "3DES-EDE-CBC":
		worsen("weak", "64-bit block cipher (Sweet32)")
	case strings.HasPrefix(cipher, "IDEA"):
		worsen("weak", "64-bit block cipher")
	case strings.Contains(cipher, "MAGMA") || strings.Contains(cipher, "28147"):
		worsen("acceptable", "GOST 64-bit block cipher")
	}
	if bits > 0 && bits < 112 && cipher != "NULL" {
		worsen("insecure", fmt.Sprintf("%d-bit key", bits))
	}
	if mac == "MD5" {
		worsen("weak", "HMAC-MD5")
	}
	if kx != "" && !cs.PFS {
		switch {
		case strings.HasPrefix(kx, "PSK") || strings.HasPrefix(kx, "RSA_PSK"):
			worsen("acceptable", "pre-shared key, no forward secrecy")
		case strings.HasPrefix(kx, "KRB5"), strings.HasPrefix(kx, "SRP"):
			worsen("weak", "no forward secrecy")
		default:
			worsen("weak", "no forward secrecy")
		}
	}
	if !aead && cipher != "NULL" && !strings.HasPrefix(cipher, "RC4") && strings.Contains(cipher, "CBC") {
		worsen("acceptable", "CBC mode")
	}
	if strings.Contains(cipher, "CCM-8") || strings.HasSuffix(cs.Name, "MGM_S") {
		worsen("acceptable", "truncated authentication tag")
	}
	if strings.HasPrefix(cs.Name, "SSL_CK_") || strings.HasPrefix(cs.Name, "SSL2_") {
		worsen("insecure", "SSLv2 cipher")
	}
	cs.Strength = strength
	cs.Note = strings.Join(notes, "; ")
}

func splitKx(kx string) (kex, auth string) {
	switch kx {
	case "RSA", "RSA_EXPORT":
		return "RSA", "RSA"
	case "NULL":
		return "NULL", "NULL"
	case "PSK":
		return "PSK", "PSK"
	case "ECCPWD":
		return "ECCPWD", "password"
	}
	if strings.HasPrefix(kx, "GOSTR341112") {
		return "VKO GOST R 34.10-2012", "GOST R 34.10-2012"
	}
	if strings.HasPrefix(kx, "KRB5") {
		return "KRB5", "Kerberos"
	}
	parts := strings.Split(kx, "_")
	kex = parts[0]
	if len(parts) > 1 {
		auth = parts[1]
		if strings.HasPrefix(kex, "SRP") && len(parts) > 2 {
			kex, auth = "SRP", parts[len(parts)-1]
			if auth == "SHA" {
				auth = "SRP"
			}
		}
	}
	if auth == "anon" {
		auth = "none (anonymous)"
	}
	if auth == "EXPORT" || strings.HasPrefix(auth, "EXPORT") {
		auth = "RSA"
	}
	return kex, auth
}

// splitCipher parses "AES_128_GCM_SHA256" into cipher, key bits, MAC, AEAD.
func splitCipher(s string) (cipher string, bits int, mac string, aead bool) {
	type spec struct {
		prefix string
		name   string
		bits   int
		aead   bool
	}
	specs := []spec{
		{"NULL", "NULL", 0, false},
		{"SHA256_SHA256", "NULL", 0, false},
		{"SHA384_SHA384", "NULL", 0, false},
		{"CHACHA20_POLY1305", "CHACHA20-POLY1305", 256, true},
		{"AES_128_GCM", "AES-128-GCM", 128, true},
		{"AES_256_GCM", "AES-256-GCM", 256, true},
		{"AES_128_CCM_8", "AES-128-CCM-8", 128, true},
		{"AES_256_CCM_8", "AES-256-CCM-8", 256, true},
		{"AES_128_CCM", "AES-128-CCM", 128, true},
		{"AES_256_CCM", "AES-256-CCM", 256, true},
		{"AES_128_CBC", "AES-128-CBC", 128, false},
		{"AES_256_CBC", "AES-256-CBC", 256, false},
		{"AEGIS_256", "AEGIS-256", 256, true},
		{"AEGIS_128L", "AEGIS-128L", 128, true},
		{"ASCONAEAD128", "ASCON-AEAD128", 128, true},
		{"ARIA_128_GCM", "ARIA-128-GCM", 128, true},
		{"ARIA_256_GCM", "ARIA-256-GCM", 256, true},
		{"ARIA_128_CBC", "ARIA-128-CBC", 128, false},
		{"ARIA_256_CBC", "ARIA-256-CBC", 256, false},
		{"CAMELLIA_128_GCM", "CAMELLIA-128-GCM", 128, true},
		{"CAMELLIA_256_GCM", "CAMELLIA-256-GCM", 256, true},
		{"CAMELLIA_128_CBC", "CAMELLIA-128-CBC", 128, false},
		{"CAMELLIA_256_CBC", "CAMELLIA-256-CBC", 256, false},
		{"3DES_EDE_CBC", "3DES-EDE-CBC", 112, false},
		{"DES40_CBC", "DES40-CBC", 40, false},
		{"DES_CBC_40", "DES40-CBC", 40, false},
		{"DES_CBC", "DES-CBC", 56, false},
		{"RC4_128", "RC4-128", 128, false},
		{"RC4_40", "RC4-40", 40, false},
		{"RC2_CBC_40", "RC2-CBC-40", 40, false},
		{"IDEA_CBC", "IDEA-CBC", 128, false},
		{"SEED_CBC", "SEED-CBC", 128, false},
		{"SM4_GCM", "SM4-GCM", 128, true},
		{"SM4_CCM", "SM4-CCM", 128, true},
		{"KUZNYECHIK_MGM", "KUZNYECHIK-MGM", 256, true},
		{"KUZNYECHIK_CTR", "KUZNYECHIK-CTR", 256, false},
		{"MAGMA_MGM", "MAGMA-MGM", 256, true},
		{"MAGMA_CTR", "MAGMA-CTR", 256, false},
		{"28147_CNT", "GOST28147-CNT", 256, false},
		{"BELT_CHE256", "BELT-CHE256", 256, true},
		{"BASH_PRG_AE256", "BASH-PRG-AE256", 256, true},
		{"BASH_PRG_AE2561", "BASH-PRG-AE256", 256, true},
	}
	for _, sp := range specs {
		if strings.HasPrefix(s, sp.prefix) {
			cipher, bits, aead = sp.name, sp.bits, sp.aead
			rest := strings.TrimPrefix(strings.TrimPrefix(s, sp.prefix), "_")
			mac = macName(rest, aead)
			return
		}
	}
	return s, 0, "", false
}

func macName(rest string, aead bool) string {
	if aead {
		return "AEAD"
	}
	switch {
	case rest == "SHA":
		return "SHA1"
	case rest == "":
		return ""
	case strings.HasPrefix(rest, "SHA"), rest == "MD5":
		return rest
	case strings.Contains(rest, "OMAC"):
		return "OMAC"
	case strings.Contains(rest, "IMIT"):
		return "GOST28147-IMIT"
	}
	return rest
}

// ---------------------------------------------------------------------------
// SSLv2

// sslv2Ciphers maps SSLv2 3-byte cipher specs (stored in the low 24 bits).
var sslv2Ciphers = map[uint32]string{
	0x010080: "SSL_CK_RC4_128_WITH_MD5",
	0x020080: "SSL_CK_RC4_128_EXPORT40_WITH_MD5",
	0x030080: "SSL_CK_RC2_128_CBC_WITH_MD5",
	0x040080: "SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5",
	0x050080: "SSL_CK_IDEA_128_CBC_WITH_MD5",
	0x060040: "SSL_CK_DES_64_CBC_WITH_MD5",
	0x0700C0: "SSL_CK_DES_192_EDE3_CBC_WITH_MD5",
}

// SSLv2CipherSpecs returns all SSLv2 cipher specs.
func SSLv2CipherSpecs() []uint32 {
	out := make([]uint32, 0, len(sslv2Ciphers))
	for k := range sslv2Ciphers {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// DescribeSSLv2 describes an SSLv2 cipher spec (always insecure).
func DescribeSSLv2(spec uint32) model.CipherSuite {
	name, ok := sslv2Ciphers[spec]
	if !ok {
		name = fmt.Sprintf("SSL_CK_UNKNOWN_0x%06X", spec)
	}
	return model.CipherSuite{Protocol: "SSLv2", ID: uint16(spec >> 8), Name: name,
		KeyExch: "RSA", Auth: "RSA", Strength: "insecure", Note: "SSLv2 is broken (DROWN)"}
}

// ---------------------------------------------------------------------------
// Named groups

// GroupName returns the IANA name of a named group.
func GroupName(id uint16) string {
	if e, ok := ianaGroups[id]; ok {
		return e.Name
	}
	if id&0x0f0f == 0x0a0a {
		return fmt.Sprintf("GREASE (0x%04x)", id)
	}
	return fmt.Sprintf("unknown (0x%04x)", id)
}

// DescribeGroup classifies a group's quantum resistance and classical strength.
func DescribeGroup(id uint16, protocol string) model.Group {
	name := GroupName(id)
	g := model.Group{ID: id, Name: name, Protocol: protocol}
	ln := strings.ToLower(name)
	pq := strings.Contains(ln, "mlkem") || strings.Contains(ln, "kyber") ||
		strings.Contains(ln, "frodo") || strings.Contains(ln, "ntru") ||
		strings.Contains(ln, "hqc") || strings.Contains(ln, "bike")
	switch {
	case pq && (ln == "mlkem512" || ln == "mlkem768" || ln == "mlkem1024"):
		g.Quantum = model.QuantumSafe
	case pq:
		g.Quantum = model.QuantumHybrid
	default:
		g.Quantum = model.QuantumVulnerable
	}
	g.Bits = groupBits(ln)
	switch {
	case g.Quantum != model.QuantumVulnerable:
		g.Strength = "strong"
	case g.Bits == 0:
		g.Strength = "acceptable"
	case g.Bits < 100:
		g.Strength = "insecure"
	case g.Bits < 128:
		g.Strength = "acceptable"
	default:
		g.Strength = "strong"
	}
	return g
}

func groupBits(ln string) int {
	switch {
	case strings.Contains(ln, "mlkem512"):
		return 128
	case strings.Contains(ln, "mlkem768"), strings.Contains(ln, "kyber768"):
		return 192
	case strings.Contains(ln, "mlkem1024"):
		return 256
	case strings.HasPrefix(ln, "sect163"), strings.HasPrefix(ln, "secp160"):
		return 80
	case strings.HasPrefix(ln, "sect193"), strings.HasPrefix(ln, "secp192"):
		return 96
	case strings.HasPrefix(ln, "sect233"), strings.HasPrefix(ln, "sect239"), strings.HasPrefix(ln, "secp224"):
		return 112
	case strings.HasPrefix(ln, "sect283"), strings.Contains(ln, "256"), ln == "x25519", ln == "cursesm2", ln == "curvesm2":
		return 128
	case strings.HasPrefix(ln, "sect409"), strings.Contains(ln, "384"):
		return 192
	case ln == "x448":
		return 224
	case strings.HasPrefix(ln, "sect571"), strings.Contains(ln, "521"), strings.Contains(ln, "512"):
		return 256
	case ln == "ffdhe2048":
		return 112
	case ln == "ffdhe3072":
		return 128
	case ln == "ffdhe4096":
		return 152
	case ln == "ffdhe6144":
		return 176
	case ln == "ffdhe8192":
		return 200
	}
	return 0
}

// ProbeGroups lists the groups the scanner tests, ordered for readability:
// post-quantum and hybrid first, then modern ECC, FFDHE and legacy curves.
func ProbeGroups() []uint16 {
	var pq, other []uint16
	for id, e := range ianaGroups {
		if strings.HasPrefix(e.Name, "arbitrary") {
			continue
		}
		if DescribeGroup(id, "").Quantum != model.QuantumVulnerable {
			pq = append(pq, id)
		} else {
			other = append(other, id)
		}
	}
	sort.Slice(pq, func(i, j int) bool { return pq[i] < pq[j] })
	sort.Slice(other, func(i, j int) bool { return other[i] < other[j] })
	return append(pq, other...)
}

// ---------------------------------------------------------------------------
// Signature schemes

// SigSchemeName returns the IANA name of a TLS SignatureScheme.
func SigSchemeName(id uint16) string {
	if e, ok := ianaSigSchemes[id]; ok {
		return e.Name
	}
	return fmt.Sprintf("unknown (0x%04x)", id)
}

// SigSchemes returns every registered signature scheme code point.
func SigSchemes() []uint16 {
	out := make([]uint16, 0, len(ianaSigSchemes))
	for id := range ianaSigSchemes {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// SigSchemeQuantum classifies a signature scheme.
func SigSchemeQuantum(id uint16) model.Quantum {
	n := strings.ToLower(SigSchemeName(id))
	switch {
	case strings.HasPrefix(n, "mldsa") && strings.Contains(n, "_"):
		return model.QuantumHybrid
	case strings.HasPrefix(n, "mldsa"), strings.HasPrefix(n, "slhdsa"), strings.Contains(n, "sphincs"), strings.Contains(n, "falcon"):
		return model.QuantumSafe
	}
	return model.QuantumVulnerable
}

// GREASE values (RFC 8701).
var GREASE = []uint16{0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
	0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa}
