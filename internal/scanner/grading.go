package scanner

import (
	"fmt"
	"sort"
	"strings"

	"github.com/rom/qcertchecker/internal/model"
	"github.com/rom/qcertchecker/internal/tlsreg"
)

// gradeCap limits the grade, following the SSL Labs rating guide's caps.
type gradeCap struct {
	grade  string
	reason string
}

var gradeRank = map[string]int{"A+": 0, "A": 1, "A-": 2, "B": 3, "C": 4, "D": 5, "E": 6, "F": 7}

func worse(a, b string) string {
	if gradeRank[b] > gradeRank[a] {
		return b
	}
	return a
}

// hstsMinAge is SSL Labs' A+ threshold (180 days).
const hstsMinAge = 180 * 24 * 3600

// finishGraded sorts findings and computes the grade: the severity-based
// grade (ignoring trust problems), lowered by any caps, raised to A+ for a
// clean service with post-quantum key exchange (and HSTS ≥ 180 days for
// HTTPS); finally replaced by T (untrusted) or M (name mismatch).
func finishGraded(s *model.ServiceResult, f []model.Finding, caps []gradeCap, http *model.HTTPInfo) {
	model.SortFindings(f)
	s.Findings = f
	var base []model.Finding
	untrusted, mismatch := false, false
	for _, x := range f {
		if x.Category == "trust" {
			if strings.Contains(x.Title, "Hostname mismatch") {
				mismatch = true
			} else {
				untrusted = true
			}
			continue
		}
		base = append(base, x)
	}
	g := Grade(base, nil) // A+ handled below
	if g == "A+" {
		g = "A"
	}
	if g != "A" && len(base) > 0 {
		for _, x := range base {
			if x.Severity == model.WorstSeverity(base) {
				caps = append(caps, gradeCap{g, string(x.Severity) + " finding: " + x.Title})
				break
			}
		}
	}
	sort.SliceStable(caps, func(i, j int) bool { return gradeRank[caps[i].grade] > gradeRank[caps[j].grade] })
	seen := map[string]bool{}
	for _, c := range caps {
		k := fmt.Sprintf("%s: %s", c.grade, c.reason)
		if !seen[k] {
			seen[k] = true
			s.GradeCaps = append(s.GradeCaps, k)
		}
		g = worse(g, c.grade)
	}
	if g == "A" && s.Quantum != nil && (s.Quantum.KeyExchange == model.QuantumHybrid || s.Quantum.KeyExchange == model.QuantumSafe) {
		if http == nil || http.Error != "" || http.HSTSMaxAge >= hstsMinAge {
			g = "A+"
		}
	}
	switch {
	case untrusted:
		s.Grade, s.GradeIfTrusted = "T", g
	case mismatch:
		s.Grade, s.GradeIfTrusted = "M", g
	default:
		s.Grade = g
	}
}

// deriveTLS adds the derived (passive) vulnerability verdicts, HTTP,
// chain, simulation and post-quantum findings, and the grade caps.
func deriveTLS(s *model.ServiceResult) ([]model.Finding, []gradeCap) {
	t := s.TLS
	var f []model.Finding
	var caps []gradeCap
	add := func(sev model.Severity, cat, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: cat, Title: title, Detail: detail})
	}
	capTo := func(g, why string) { caps = append(caps, gradeCap{g, why}) }

	sup := map[string]bool{}
	for _, p := range t.Protocols {
		if p.Supported {
			sup[p.Name] = true
			if s.TLSVersion == "" || p.Version > versionOf(s.TLSVersion) {
				s.TLSVersion = p.Name
			}
		}
	}
	type facts struct{ cbc, export, exportDH, rc4, des64, staticDH, aead, pfs, rc4Modern, des64Modern, rc4Only bool }
	var x facts
	cbcBy := map[string]bool{}
	nonRC4 := false
	minDH := 0
	for _, cs := range t.CipherSuites {
		u := strings.ToUpper(cs.Name)
		mod := cs.Protocol == "TLS 1.1" || cs.Protocol == "TLS 1.2" || cs.Protocol == "TLS 1.3"
		if strings.Contains(cs.Cipher, "CBC") {
			x.cbc = true
			cbcBy[cs.Protocol] = true
		}
		if strings.Contains(u, "EXPORT") {
			x.export = true
			if strings.Contains(u, "DH") {
				x.exportDH = true
			}
		}
		if strings.HasPrefix(cs.Cipher, "RC4") {
			x.rc4 = true
			x.rc4Modern = x.rc4Modern || mod
		} else if cs.Protocol != "SSLv2" {
			nonRC4 = true
		}
		if cs.Cipher == "3DES-EDE-CBC" || strings.HasPrefix(cs.Cipher, "IDEA") {
			x.des64 = true
			x.des64Modern = x.des64Modern || mod
		}
		if strings.HasPrefix(u, "TLS_DH_") && !strings.Contains(u, "ANON") {
			x.staticDH = true
		}
		if cs.AEAD {
			x.aead = true
		}
		if cs.PFS {
			x.pfs = true
		}
		var bits int
		if _, err := fmt.Sscanf(cs.KexDetail, "DH %d bits", &bits); err == nil && (minDH == 0 || bits < minDH) {
			minDH = bits
		}
	}
	x.rc4Only = x.rc4 && !nonRC4
	vulns := t.Vulnerabilities
	derived := func(id, name, cve string, sev model.Severity, vulnerable bool, yes, no string) {
		v := model.Vulnerability{ID: id, Name: name, CVE: cve, Severity: sev, Status: model.VulnNotVulnerable, Detail: no}
		if vulnerable {
			v.Status, v.Detail = model.VulnVulnerable, yes
		}
		vulns = append(vulns, v)
	}
	fullScan := len(t.CipherSuites) > len(t.Protocols) // quick mode only lists one suite per protocol
	derived("drown", "DROWN", "CVE-2016-0800", model.SevCritical, sup["SSLv2"], "SSLv2 is enabled on this service.", "SSLv2 not offered on this port (DROWN also applies if the same key is used on any SSLv2 service elsewhere).")
	derived("poodle", "POODLE (SSLv3)", "CVE-2014-3566", model.SevHigh, sup["SSLv3"] && cbcBy["SSLv3"], "SSLv3 with CBC suites is enabled.", "SSLv3 with CBC not offered.")
	derived("beast", "BEAST", "CVE-2011-3389", model.SevLow, cbcBy["TLS 1.0"] || cbcBy["SSLv3"], "CBC suites are offered with TLS 1.0/SSLv3 (mitigated in all modern clients by 1/n-1 record splitting).", "No CBC suites with TLS 1.0 or SSLv3.")
	if t.Compression != nil {
		derived("crime", "CRIME (TLS compression)", "CVE-2012-4929", model.SevHigh, *t.Compression, "TLS-level compression is enabled.", "TLS compression disabled.")
	}
	switch {
	case t.HTTP == nil || t.HTTP.Error != "":
		vulns = append(vulns, model.Vulnerability{ID: "breach", Name: "BREACH (HTTP compression)", CVE: "CVE-2013-3587", Severity: model.SevLow, Status: model.VulnNotTested, Detail: "no HTTP response examined"})
	default:
		derived("breach", "BREACH (HTTP compression)", "CVE-2013-3587", model.SevLow, t.HTTP.ContentEncoding != "", "The response to GET / is compressed ("+t.HTTP.ContentEncoding+"); pages reflecting user input next to secrets may leak them.", "HTTP response not compressed.")
	}
	if fullScan {
		derived("freak", "FREAK (export RSA)", "CVE-2015-0204", model.SevCritical, x.export && !x.exportDH, "RSA_EXPORT suites accepted.", "No export RSA suites.")
		derived("logjam", "Logjam (weak DH)", "CVE-2015-4000", model.SevHigh, x.exportDH || (minDH > 0 && minDH <= 1024), fmt.Sprintf("DHE with %d-bit parameters or export DH suites accepted.", minDH), "No export DH and no DHE groups ≤1024 bits.")
		derived("sweet32", "Sweet32 (64-bit block ciphers)", "CVE-2016-2183", model.SevMedium, x.des64, "3DES/IDEA suites accepted.", "No 64-bit block ciphers.")
		derived("rc4", "RC4", "CVE-2015-2808", model.SevHigh, x.rc4, "RC4 suites accepted.", "No RC4 suites.")
		derived("lucky13", "LUCKY13 (CBC timing)", "CVE-2013-0169", model.SevInfo, x.cbc, "CBC suites accepted; safe only with constant-time implementations.", "No CBC suites.")
		derived("raccoon", "Raccoon (static DH)", "CVE-2020-1968", model.SevLow, x.staticDH, "Static (non-ephemeral) DH key exchange suites accepted.", "No static DH suites.")
	}
	if t.SecureReneg != nil {
		derived("insecure-renegotiation", "Insecure renegotiation", "CVE-2009-3555", model.SevHigh, !*t.SecureReneg, "RFC 5746 secure renegotiation is not supported.", "Secure renegotiation (RFC 5746) supported.")
	}
	if t.FallbackSCSV != nil {
		derived("fallback-scsv", "Downgrade protection (TLS_FALLBACK_SCSV)", "", model.SevLow, !*t.FallbackSCSV, "Server accepted a flagged fallback connection.", "Inappropriate fallback rejected (RFC 7507).")
	}
	vulns = append(vulns, model.Vulnerability{ID: "ticketbleed", Name: "Ticketbleed (F5)", CVE: "CVE-2016-9244", Severity: model.SevCritical, Status: model.VulnNotTested, Detail: "requires resuming a real session ticket; not implemented"})
	t.Vulnerabilities = vulns

	// Findings for actively confirmed vulnerabilities (derived ones are
	// already reported by the protocol/cipher checks).
	for _, v := range vulns {
		if !v.Active || v.Status != model.VulnVulnerable {
			continue
		}
		title := v.Name
		if v.CVE != "" {
			title += " (" + v.CVE + ")"
		}
		add(v.Severity, "vulnerability", "Vulnerable to "+title, v.Detail)
		if v.Severity == model.SevCritical {
			capTo("F", v.Name)
		}
	}

	// Grade caps (SSL Labs rating guide 2009r, simplified).
	if sup["SSLv2"] {
		capTo("F", "SSLv2 supported")
	}
	if t.SecureReneg != nil && !*t.SecureReneg {
		capTo("F", "insecure renegotiation")
	}
	if x.export {
		capTo("F", "export cipher suites")
	}
	if x.rc4Only {
		capTo("F", "RC4 is the only cipher")
	}
	if minDH > 0 && minDH < 1024 {
		capTo("F", fmt.Sprintf("DH parameters below 1024 bits (%d)", minDH))
	}
	if sup["SSLv3"] {
		capTo("C", "SSLv3 / POODLE")
	}
	if !sup["TLS 1.2"] && !sup["TLS 1.3"] {
		capTo("C", "no TLS 1.2 support")
	}
	if t.Compression != nil && *t.Compression {
		capTo("C", "TLS compression (CRIME)")
	}
	if x.rc4Modern {
		capTo("C", "RC4 with TLS 1.1 or newer")
	}
	if x.des64Modern {
		capTo("C", "64-bit block cipher with TLS 1.1 or newer")
	}
	if sup["TLS 1.0"] || sup["TLS 1.1"] {
		capTo("B", "TLS 1.0/1.1 supported")
	}
	if fullScan && !x.pfs && len(t.CipherSuites) > 0 {
		capTo("B", "no forward secrecy")
	}
	if fullScan && !x.aead && len(t.CipherSuites) > 0 {
		capTo("B", "no AEAD cipher suites")
		add(model.SevMedium, "cipher", "No AEAD cipher suites", "Only CBC/stream suites are available; GCM or ChaCha20-Poly1305 suites are expected.")
	}
	if minDH > 0 && minDH < 2048 {
		capTo("B", fmt.Sprintf("DH parameters below 2048 bits (%d)", minDH))
	}
	if !sup["TLS 1.3"] && (sup["TLS 1.2"] || sup["TLS 1.1"] || sup["TLS 1.0"]) {
		capTo("A-", "no TLS 1.3")
	}

	// Chain completeness, stapling, CT.
	if len(t.Chains) > 0 && len(t.Chains[0]) > 0 {
		leaf := t.Chains[0][0]
		if t.ChainTrusted != nil && !*t.ChainTrusted && len(t.Chains[0]) == 1 && !leaf.SelfSigned && strings.Contains(t.ChainError, "unknown authority") {
			add(model.SevMedium, "chain", "Incomplete certificate chain", "The server sends only the leaf certificate; clients without the intermediate cached will fail to validate it. Serve the full chain (leaf + intermediates).")
			capTo("B", "incomplete certificate chain")
		}
		if leaf.MustStaple && !t.OCSPStapled {
			add(model.SevMedium, "chain", "OCSP Must-Staple certificate without a stapled response", "Clients that enforce Must-Staple will refuse the connection.")
		}
		for _, ch := range t.Chains {
			if len(ch) == 0 {
				continue
			}
			l := ch[0]
			if l.NotAfter != nil && (s.CertExpiry == nil || l.NotAfter.Before(*s.CertExpiry)) {
				na := *l.NotAfter
				s.CertExpiry, s.CertDaysLeft = &na, l.DaysLeft
			}
		}
	}
	if len(t.SigSchemes) > 0 && strings.Contains(t.SigSchemes[0], "sha1") {
		add(model.SevMedium, "key-exchange", "SHA-1 preferred for TLS 1.2 handshake signatures", "The server signs its key exchange with "+t.SigSchemes[0]+" when the client allows it (SLOTH-class weakness).")
	}

	// HTTP security headers.
	if h := t.HTTP; h != nil && h.Error == "" {
		switch {
		case h.HSTS == "":
			add(model.SevLow, "http", "No HTTP Strict Transport Security (HSTS)", "Without HSTS, first visits and typed URLs can be downgraded to HTTP (SSL stripping).")
			capTo("A-", "HSTS missing")
		case h.HSTSMaxAge < hstsMinAge:
			add(model.SevLow, "http", fmt.Sprintf("HSTS max-age too short (%d days)", h.HSTSMaxAge/86400), "Use at least 180 days (15552000 s); one year is common.")
			capTo("A-", "HSTS max-age below 180 days")
		default:
			add(model.SevOK, "http", fmt.Sprintf("HSTS enabled (max-age %d days)", h.HSTSMaxAge/86400), h.HSTS)
		}
		if h.HPKP {
			add(model.SevInfo, "http", "HTTP Public Key Pinning header present", "HPKP is deprecated and ignored by browsers; a mistake can lock users out. Remove it.")
		}
		if h.ContentEncoding != "" {
			add(model.SevLow, "http", "HTTP compression enabled (BREACH)", "Responses are "+h.ContentEncoding+"-compressed; if pages reflect user input next to secrets (CSRF tokens), BREACH can recover them.")
		}
	}

	// Client simulations.
	var modernFail, legacyFail []string
	for i, sim := range t.Simulations {
		if sim.Error == "" {
			continue
		}
		if i < 7 {
			modernFail = append(modernFail, sim.Client)
		} else {
			legacyFail = append(legacyFail, sim.Client)
		}
	}
	if len(modernFail) > 0 {
		add(model.SevHigh, "compatibility", "Modern clients cannot connect", strings.Join(modernFail, ", "))
	}
	if len(legacyFail) > 0 {
		add(model.SevInfo, "compatibility", "Legacy clients cannot connect", strings.Join(legacyFail, ", ")+" (expected for a modern configuration).")
	}

	// Post-quantum parameter advice (CIRG statement, 30 Nov 2026).
	var hybrid, pure, level1024 bool
	for _, g := range t.Groups {
		switch g.Quantum {
		case model.QuantumHybrid:
			hybrid = true
		case model.QuantumSafe:
			pure = true
		}
		if strings.Contains(g.Name, "1024") && g.Quantum != model.QuantumVulnerable {
			level1024 = true
		}
	}
	const cirg = "The Cryptography Incident Review Group (statement of 30 Nov 2026) assesses a new quasi-polynomial quantum attack on module lattices as asymptotic only — not practical against ML-KEM/ML-DSA — and recommends continuing the PQ transition, choosing the highest security level an application can support, and hybrids combining different mathematical foundations."
	if hybrid && !level1024 {
		add(model.SevInfo, "quantum", "ML-KEM-1024 hybrid not offered", "Consider also offering SecP384r1MLKEM1024. "+cirg)
	}
	if pure && !hybrid {
		add(model.SevLow, "quantum", "Pure ML-KEM key exchange without a classical hybrid", "If the lattice assumption weakens, nothing else protects the session. "+cirg)
	}
	if hybrid || pure {
		classical := []string{}
		for _, sim := range t.Simulations {
			if sim.Error == "" && sim.Protocol == "TLS 1.3" && sim.Quantum == model.QuantumVulnerable && (strings.HasPrefix(sim.Client, "Chrome") || strings.HasPrefix(sim.Client, "Firefox")) {
				classical = append(classical, sim.Client)
			}
		}
		if len(classical) > 0 {
			add(model.SevInfo, "quantum", "PQ-capable browsers negotiate a classical group", strings.Join(classical, ", ")+" offer X25519MLKEM768 but the server prefers a classical group; put the hybrid first in the server's group list.")
		}
	}
	return f, caps
}

func versionOf(name string) uint16 {
	for _, v := range tlsreg.AllVersions {
		if tlsreg.VersionName(v) == name {
			return v
		}
	}
	return 0
}
