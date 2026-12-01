package scanner

import (
	"fmt"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// AssessTLS derives findings, a quantum-readiness summary and a grade for a
// TLS service.
func AssessTLS(s *model.ServiceResult) {
	t := s.TLS
	var f []model.Finding
	if s.RDP != nil {
		f = append(f, rdpFindings(s.RDP)...)
	}
	if s.OpenVPN != nil {
		f = append(f, openVPNFindings(s.OpenVPN)...)
	}
	if s.QUIC != nil {
		f = append(f, quicFindings(s.QUIC)...)
	}
	if s.NTS != nil {
		f = append(f, ntsFindings(s.NTS, s.TLS)...)
	}
	if s.LDAP != nil {
		f = append(f, ldapFindings(s.LDAP, true)...)
	}
	if s.MSSQL != nil {
		f = append(f, mssqlFindings(s.MSSQL, s.TLS)...)
	}
	if s.RadSec != nil {
		f = append(f, radsecFindings(s.RadSec, s.TLS)...)
	}
	if s.MongoDB != nil || s.Redis != nil {
		f = append(f, databaseFindings(s)...)
	}
	f = append(f, caaDANEFindings(s)...)
	f = append(f, pkiFindings(s.TLS, time.Time{})...)
	add := func(sev model.Severity, cat, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: cat, Title: title, Detail: detail})
	}
	sup := map[string]bool{}
	for _, p := range t.Protocols {
		sup[p.Name] = p.Supported
	}
	if sup["SSLv2"] {
		add(model.SevCritical, "protocol", "SSLv2 supported", "SSLv2 is fundamentally broken (DROWN, CVE-2016-0800).")
	}
	if sup["SSLv3"] {
		add(model.SevCritical, "protocol", "SSLv3 supported", "SSLv3 is broken (POODLE, CVE-2014-3566) and prohibited by RFC 7568.")
	}
	if sup["TLS 1.0"] {
		add(model.SevMedium, "protocol", "TLS 1.0 supported", "Deprecated by RFC 8996; lacks modern AEAD ciphers (BEAST era).")
	}
	if sup["TLS 1.1"] {
		add(model.SevMedium, "protocol", "TLS 1.1 supported", "Deprecated by RFC 8996.")
	}
	if !sup["TLS 1.2"] && !sup["TLS 1.3"] {
		add(model.SevHigh, "protocol", "Neither TLS 1.2 nor TLS 1.3 supported", "Modern clients will refuse to connect.")
	} else if !sup["TLS 1.3"] {
		add(model.SevLow, "protocol", "TLS 1.3 not supported", "TLS 1.3 is required for post-quantum key exchange and removes legacy weaknesses.")
	}

	// Cipher suites, grouped by problem.
	group := map[string][]string{}
	var order []string
	note := func(key string, cs model.CipherSuite) {
		if _, ok := group[key]; !ok {
			order = append(order, key)
		}
		n := cs.Name + " (" + cs.Protocol + ")"
		for _, x := range group[key] {
			if x == n {
				return
			}
		}
		group[key] = append(group[key], n)
	}
	hasPFS := false
	for _, cs := range t.CipherSuites {
		if cs.Protocol == "SSLv2" {
			continue
		}
		u := strings.ToUpper(cs.Name)
		switch {
		case cs.Cipher == "NULL":
			note("null", cs)
		case strings.Contains(u, "ANON"):
			note("anon", cs)
		case strings.Contains(u, "EXPORT") || (cs.Bits > 0 && cs.Bits < 64):
			note("export", cs)
		case strings.HasPrefix(cs.Cipher, "RC4"):
			note("rc4", cs)
		case strings.HasPrefix(cs.Cipher, "DES-") || strings.HasPrefix(cs.Cipher, "DES40"):
			note("des", cs)
		case cs.Cipher == "3DES-EDE-CBC" || strings.HasPrefix(cs.Cipher, "IDEA"):
			note("64bit", cs)
		}
		if cs.MAC == "MD5" {
			note("md5", cs)
		}
		if cs.PFS {
			hasPFS = true
		} else {
			note("nopfs", cs)
		}
		if !cs.AEAD && strings.Contains(cs.Cipher, "CBC") && cs.Protocol != "TLS 1.0" && cs.Protocol != "SSLv3" {
			note("cbc", cs)
		}
		if strings.HasPrefix(cs.KexDetail, "DH ") {
			var bits int
			fmt.Sscanf(cs.KexDetail, "DH %d bits", &bits)
			switch {
			case bits > 0 && bits <= 1024:
				note("dh1024", cs)
			case bits > 0 && bits < 2048:
				note("dhweak", cs)
			}
		}
	}
	defs := map[string]struct {
		sev        model.Severity
		cat, title string
		detail     string
	}{
		"null":   {model.SevCritical, "cipher", "NULL (unencrypted) cipher suites accepted", "Traffic can be sent in clear text."},
		"anon":   {model.SevCritical, "cipher", "Anonymous cipher suites accepted", "No server authentication: trivial man-in-the-middle."},
		"export": {model.SevCritical, "cipher", "Export-grade cipher suites accepted", "FREAK / Logjam: 40–56 bit keys broken in minutes."},
		"rc4":    {model.SevHigh, "cipher", "RC4 cipher suites accepted", "RC4 biases allow plaintext recovery; prohibited by RFC 7465."},
		"des":    {model.SevHigh, "cipher", "Single-DES cipher suites accepted", "56-bit DES is brute-forceable."},
		"64bit":  {model.SevMedium, "cipher", "64-bit block ciphers (3DES/IDEA) accepted", "Sweet32 (CVE-2016-2183) birthday attacks on long-lived connections."},
		"md5":    {model.SevMedium, "cipher", "HMAC-MD5 cipher suites accepted", ""},
		"nopfs":  {model.SevLow, "cipher", "Cipher suites without forward secrecy accepted", "Static RSA/DH key exchange: a future key compromise decrypts recorded traffic."},
		"cbc":    {model.SevInfo, "cipher", "CBC-mode cipher suites accepted (TLS 1.1+)", "Not broken in TLS 1.2 with correct implementations, but AEAD suites are preferred."},
		"dh1024": {model.SevHigh, "key-exchange", "DHE with ≤1024-bit parameters", "Logjam (CVE-2015-4000): use ≥2048-bit or RFC 7919 groups, or prefer ECDHE."},
		"dhweak": {model.SevMedium, "key-exchange", "DHE with parameters below 2048 bits", ""},
	}
	for _, k := range order {
		d := defs[k]
		list := group[k]
		detail := d.detail
		if len(list) > 0 {
			shown := list
			if len(shown) > 6 {
				shown = append(append([]string(nil), list[:6]...), fmt.Sprintf("… %d more", len(list)-6))
			}
			detail = strings.TrimSpace(detail + " Suites: " + strings.Join(shown, ", ") + ".")
		}
		sev := d.sev
		if k == "nopfs" && !hasPFS {
			sev, d.title = model.SevHigh, "No forward secrecy: only static key exchange offered"
		}
		add(sev, d.cat, d.title, detail)
	}
	for proto, srvOrder := range t.ServerOrder {
		if !srvOrder && proto != "TLS 1.3" {
			weak := false
			for _, cs := range t.CipherSuites {
				if cs.Protocol == proto && (cs.Strength == "weak" || cs.Strength == "insecure") {
					weak = true
				}
			}
			if weak {
				add(model.SevLow, "cipher", "No server cipher preference ("+proto+")", "The client chooses the suite, so weaker offered suites may be used.")
			}
		}
	}

	// Groups.
	for _, g := range t.Groups {
		if g.Strength == "insecure" {
			add(model.SevMedium, "key-exchange", "Weak key-exchange group "+g.Name, fmt.Sprintf("~%d-bit security.", g.Bits))
		}
	}

	// Session features.
	if t.SecureReneg != nil && !*t.SecureReneg {
		add(model.SevMedium, "config", "Secure renegotiation not supported", "RFC 5746 missing: renegotiation injection (CVE-2009-3555).")
	}
	if t.Compression != nil && *t.Compression {
		add(model.SevHigh, "config", "TLS compression enabled", "CRIME (CVE-2012-4929) can recover secrets such as cookies.")
	}
	if t.FallbackSCSV != nil && !*t.FallbackSCSV {
		add(model.SevLow, "config", "TLS_FALLBACK_SCSV not supported", "Downgrade protection (RFC 7507) is missing.")
	}
	if t.ExtMasterSec != nil && !*t.ExtMasterSec && (sup["TLS 1.2"] || sup["TLS 1.1"] || sup["TLS 1.0"]) {
		add(model.SevLow, "config", "Extended Master Secret not supported", "RFC 7627 protects TLS ≤1.2 against triple-handshake attacks.")
	}
	if t.Heartbeat != nil && *t.Heartbeat {
		add(model.SevInfo, "config", "Heartbeat extension enabled", "Not a vulnerability by itself (Heartbleed was an implementation bug) but rarely needed.")
	}

	// Certificates.
	if t.ChainTrusted != nil && !*t.ChainTrusted {
		add(model.SevHigh, "trust", "Certificate chain not trusted", t.ChainError)
	} else if t.ChainTrusted == nil && t.ChainError != "" {
		add(model.SevHigh, "chain", "Certificate problem", t.ChainError)
	}
	for ci, chain := range t.Chains {
		for _, c := range chain {
			role := "Leaf"
			if c.ChainIndex > 0 {
				role = "Intermediate"
				if c.SelfSigned {
					role = "Root"
				}
			}
			if len(t.Chains) > 1 {
				role = fmt.Sprintf("%s (chain %d)", role, ci+1)
			}
			for _, cf := range c.Findings {
				if cf.Severity == model.SevOK {
					continue
				}
				if c.ChainIndex > 0 && strings.HasPrefix(cf.Title, "Quantum-vulnerable") {
					continue // reported once, on the leaf
				}
				if c.ChainIndex > 0 && c.SelfSigned && (strings.HasPrefix(cf.Title, "Self-signed") || strings.HasPrefix(cf.Title, "Signed with")) {
					continue
				}
				if cf.Category != "chain" && !(cf.Category == "trust" && strings.HasPrefix(cf.Title, "Distrusted")) {
					cf.Title = role + ": " + cf.Title
				}
				if cf.Category == "certificate" || cf.Category == "key" {
					cf.Category = "certificate"
				}
				f = append(f, cf)
			}
		}
	}

	// Quantum readiness.
	q := &model.QuantumSummary{KeyExchange: model.QuantumVulnerable, Authentication: model.QuantumVulnerable}
	for _, g := range t.Groups {
		if g.Quantum == model.QuantumSafe || g.Quantum == model.QuantumHybrid {
			q.PQAlgorithms = append(q.PQAlgorithms, g.Name)
			if q.KeyExchange != model.QuantumSafe {
				q.KeyExchange = g.Quantum
			}
		}
	}
	if len(t.Chains) > 0 && len(t.Chains[0]) > 0 {
		leaf := t.Chains[0][0]
		allPQ := true
		for _, ch := range t.Chains {
			if len(ch) > 0 {
				l := ch[0]
				if l.KeyQuantum == model.QuantumSafe || l.KeyQuantum == model.QuantumHybrid {
					q.PQAlgorithms = append(q.PQAlgorithms, l.KeyAlgorithm)
				} else {
					allPQ = false
				}
			}
		}
		if allPQ {
			q.Authentication = leaf.KeyQuantum
		}
	}
	q.Verdict = quantumVerdict(q)
	s.Quantum = q
	extra, caps := deriveTLS(s)
	f = append(f, extra...)
	switch q.KeyExchange {
	case model.QuantumVulnerable:
		add(model.SevLow, "quantum", "No post-quantum key exchange", "Recorded sessions could be decrypted by a future quantum computer (harvest-now-decrypt-later). Enable X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, nginx/Caddy with a PQ-capable TLS library).")
	default:
		add(model.SevOK, "quantum", "Post-quantum hybrid key exchange supported", strings.Join(q.PQAlgorithms, ", "))
	}
	finishGraded(s, f, caps, t.HTTP)
}

// AssessSSH derives findings, quantum readiness and a grade for SSH.
func AssessSSH(s *model.ServiceResult) {
	r := s.SSH
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "ssh", Title: title, Detail: detail})
	}
	if strings.HasPrefix(r.ProtoVersion, "1.") {
		if r.ProtoVersion == "1.99" {
			add(model.SevHigh, "SSH protocol 1 still enabled (1.99)", "SSH-1 is cryptographically broken.")
		} else {
			add(model.SevCritical, "SSH protocol 1 only", "SSH-1 is cryptographically broken.")
			finish(s, f)
			return
		}
	}
	check := func(kind string, algs []model.SSHAlgorithm) {
		var weak, insec []string
		for _, a := range algs {
			switch a.Strength {
			case "weak":
				weak = append(weak, a.Name)
			case "insecure":
				insec = append(insec, a.Name)
			}
		}
		if len(insec) > 0 {
			add(model.SevHigh, "Insecure "+kind+" offered", strings.Join(insec, ", "))
		}
		if len(weak) > 0 {
			add(model.SevMedium, "Weak "+kind+" offered", strings.Join(weak, ", "))
		}
	}
	check("key exchange algorithms", r.KexAlgorithms)
	check("host key algorithms", r.HostKeyAlgs)
	check("ciphers", r.Ciphers)
	check("MAC algorithms", r.MACs)
	for _, c := range r.Compression {
		if c == "zlib" {
			add(model.SevInfo, "Pre-authentication compression (zlib)", "Prefer zlib@openssh.com (compression after authentication).")
		}
	}

	// Terrapin (CVE-2023-48795).
	chacha, cbc, etm := false, false, false
	for _, c := range r.Ciphers {
		if c.Name == "chacha20-poly1305@openssh.com" {
			chacha = true
		}
		if strings.HasSuffix(c.Name, "-cbc") {
			cbc = true
		}
	}
	for _, m := range r.MACs {
		if strings.HasSuffix(m.Name, "-etm@openssh.com") {
			etm = true
		}
	}
	if (chacha || (cbc && etm)) && !r.StrictKex {
		add(model.SevMedium, "Vulnerable to Terrapin (CVE-2023-48795)", "ChaCha20-Poly1305 or CBC+EtM is offered without strict key exchange; an attacker can drop handshake messages (e.g. downgrade keystroke-timing protection). Upgrade to OpenSSH ≥9.6 or disable those algorithms.")
	}

	if m := oldOpenSSH(r.Software); m != "" {
		add(model.SevLow, "Outdated SSH software", m)
	}

	for _, hk := range r.HostKeys {
		for _, cf := range hk.Findings {
			if cf.Severity == model.SevOK || strings.HasPrefix(cf.Title, "Quantum-vulnerable") {
				continue
			}
			cf.Title = "Host key " + hk.KeyAlgorithm + ": " + cf.Title
			f = append(f, cf)
		}
	}

	q := &model.QuantumSummary{KeyExchange: model.QuantumVulnerable, Authentication: model.QuantumVulnerable}
	for _, a := range r.KexAlgorithms {
		if a.Quantum == model.QuantumHybrid || a.Quantum == model.QuantumSafe {
			q.KeyExchange = a.Quantum
			q.PQAlgorithms = append(q.PQAlgorithms, a.Name)
		}
	}
	pqHost := len(r.HostKeys) > 0
	for _, hk := range r.HostKeys {
		if hk.KeyQuantum != model.QuantumSafe && hk.KeyQuantum != model.QuantumHybrid {
			pqHost = false
		} else {
			q.PQAlgorithms = append(q.PQAlgorithms, hk.SSHKeyType)
		}
	}
	if pqHost {
		q.Authentication = model.QuantumSafe
	}
	q.Verdict = quantumVerdict(q)
	s.Quantum = q
	if q.KeyExchange == model.QuantumVulnerable {
		add(model.SevLow, "No post-quantum key exchange", "Enable mlkem768x25519-sha256 (OpenSSH ≥9.9, default in 10.0) or sntrup761x25519-sha512 to protect sessions against harvest-now-decrypt-later.")
	} else {
		f = append(f, model.Finding{Severity: model.SevOK, Category: "quantum", Title: "Post-quantum hybrid key exchange supported", Detail: strings.Join(q.PQAlgorithms, ", ")})
	}
	for i := range f {
		if f[i].Title == "No post-quantum key exchange" {
			f[i].Category = "quantum"
		}
	}
	if q.KeyExchange != model.QuantumVulnerable {
		has1024 := false
		for _, a := range q.PQAlgorithms {
			if strings.Contains(a, "1024") {
				has1024 = true
			}
		}
		if !has1024 {
			f = append(f, model.Finding{Severity: model.SevInfo, Category: "quantum", Title: "Highest post-quantum security level not offered",
				Detail: "The Cryptography Incident Review Group (30 Nov 2026) recommends the highest security level each application can support; consider mlkem1024nistp384-sha384 alongside the current hybrid."})
		}
	}
	for _, hk := range r.HostKeys {
		if hk.Kind == "ssh-certificate" && hk.NotAfter != nil {
			na := *hk.NotAfter
			if s.CertExpiry == nil || na.Before(*s.CertExpiry) {
				s.CertExpiry, s.CertDaysLeft = &na, hk.DaysLeft
			}
		}
	}
	finishGraded(s, f, nil, nil)
}

func oldOpenSSH(sw string) string {
	if !strings.HasPrefix(sw, "OpenSSH_") {
		return ""
	}
	v := strings.TrimPrefix(sw, "OpenSSH_")
	var maj, min int
	fmt.Sscanf(v, "%d.%d", &maj, &min)
	if maj > 0 && (maj < 8 || (maj == 8 && min < 8)) {
		return fmt.Sprintf("%s is older than 8.8; several releases with security fixes have been missed (e.g. CVE-2023-38408, CVE-2024-6387 regreSSHion for 8.5–9.7).", sw)
	}
	if maj == 9 && min < 8 || maj == 8 && min >= 5 {
		return sw + " may be affected by regreSSHion (CVE-2024-6387, OpenSSH 8.5p1–9.7p1) unless patched by the distribution."
	}
	return ""
}

func quantumVerdict(q *model.QuantumSummary) string {
	switch {
	case q.KeyExchange != model.QuantumVulnerable && q.Authentication != model.QuantumVulnerable:
		return "Fully post-quantum: key exchange and authentication resist quantum attacks."
	case q.KeyExchange != model.QuantumVulnerable:
		return "Key exchange is post-quantum (protected against harvest-now-decrypt-later). Authentication still uses classical signatures, which only need replacing before a quantum computer exists."
	default:
		return "Not quantum-safe: session keys use classical (EC)DH and could be recovered from recorded traffic by a future quantum computer."
	}
}

// finish sorts findings and computes a grade.
func finish(s *model.ServiceResult, f []model.Finding) {
	model.SortFindings(f)
	s.Findings = f
	s.Grade = Grade(f, s.Quantum)
}

// Grade maps the worst finding to a letter grade.
func Grade(f []model.Finding, q *model.QuantumSummary) string {
	switch model.WorstSeverity(f) {
	case model.SevCritical:
		return "F"
	case model.SevHigh:
		return "C"
	case model.SevMedium:
		return "B"
	}
	// Low findings other than "no PQ key exchange" cost the plus.
	onlyPQ := true
	for _, x := range f {
		if x.Severity == model.SevLow && x.Category != "quantum" {
			onlyPQ = false
		}
	}
	if !onlyPQ {
		return "A-"
	}
	if q != nil && q.KeyExchange != model.QuantumVulnerable {
		return "A+"
	}
	return "A"
}
