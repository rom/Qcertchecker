// Package report renders a ScanResult as text, JSON, CSV, Markdown, HTML or
// PDF. All formats are produced with the standard library only.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// Formats lists the supported output formats.
var Formats = []string{"text", "json", "csv", "md", "html", "pdf"}

// ContentType returns the MIME type and file extension for a format.
func ContentType(format string) (string, string) {
	switch format {
	case "json":
		return "application/json", "json"
	case "csv":
		return "text/csv; charset=utf-8", "csv"
	case "md", "markdown":
		return "text/markdown; charset=utf-8", "md"
	case "html":
		return "text/html; charset=utf-8", "html"
	case "pdf":
		return "application/pdf", "pdf"
	}
	return "text/plain; charset=utf-8", "txt"
}

// Write renders r in the given format.
func Write(w io.Writer, r *model.ScanResult, format string, color bool) error {
	if r.Stats == nil {
		r.Finalize()
	}
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "csv":
		return writeCSV(w, r)
	case "md", "markdown":
		return writeMarkdown(w, r)
	case "html":
		return writeHTML(w, r)
	case "pdf":
		_, err := w.Write(PDF(r))
		return err
	case "text", "txt", "":
		return writeText(w, r, color)
	}
	return fmt.Errorf("unknown format %q (want %s)", format, strings.Join(Formats, ", "))
}

// ---------------------------------------------------------------------------
// Plain text (also the base of the PDF).

const (
	cReset  = "\x1b[0m"
	cBold   = "\x1b[1m"
	cDim    = "\x1b[2m"
	cRed    = "\x1b[31m"
	cGreen  = "\x1b[32m"
	cYellow = "\x1b[33m"
	cBlue   = "\x1b[34m"
	cMag    = "\x1b[35m"
	cCyan   = "\x1b[36m"
)

type tw struct {
	w     io.Writer
	color bool
	err   error
}

func (t *tw) c(code, s string) string {
	if !t.color || code == "" {
		return s
	}
	return code + s + cReset
}

func (t *tw) f(format string, a ...any) {
	if t.err == nil {
		_, t.err = fmt.Fprintf(t.w, format, a...)
	}
}

func sevColor(s model.Severity) string {
	switch s {
	case model.SevCritical, model.SevHigh:
		return cRed
	case model.SevMedium:
		return cYellow
	case model.SevLow:
		return cCyan
	case model.SevOK:
		return cGreen
	}
	return cDim
}

func strengthColor(s string) string {
	switch s {
	case "strong":
		return cGreen
	case "acceptable":
		return ""
	case "weak":
		return cYellow
	case "insecure":
		return cRed
	}
	return cDim
}

func quantumColor(q model.Quantum) string {
	switch q {
	case model.QuantumSafe, model.QuantumHybrid:
		return cGreen
	case model.QuantumVulnerable:
		return cYellow
	}
	return ""
}

func gradeColor(g string) string {
	switch {
	case strings.HasPrefix(g, "A"):
		return cGreen
	case g == "B":
		return cYellow
	}
	return cRed
}

func versionColor(v string) string {
	switch v {
	case "TLS 1.3", "TLS 1.2":
		return cGreen
	case "TLS 1.1", "TLS 1.0":
		return cYellow
	}
	return cRed
}

func expiryWarned(f []model.Finding) bool {
	for _, x := range f {
		if x.Category == "expiry" && (x.Severity == model.SevMedium || x.Severity == model.SevHigh) {
			return true
		}
	}
	return false
}

func vulnColor(status string) string {
	switch status {
	case model.VulnVulnerable:
		return cRed
	case model.VulnNotVulnerable:
		return cGreen
	case model.VulnInconclusive:
		return cYellow
	}
	return cDim
}

func yn(b *bool) string {
	if b == nil {
		return "—"
	}
	if *b {
		return "yes"
	}
	return "no"
}

func writeText(w io.Writer, r *model.ScanResult, color bool) error {
	t := &tw{w: w, color: color}
	t.f("%s %s — %s\n", t.c(cBold, r.Tool), r.Version, r.Started.Format(time.RFC3339))
	for _, s := range r.Services {
		textService(t, s)
	}
	for _, m := range r.Mail {
		t.f("\n%s %s\n", t.c(cBold, "══ Mail domain"), t.c(cBold, m.Domain))
		if m.Error != "" {
			t.f("  %s %s\n", t.c(cRed, "error:"), m.Error)
		}
		if len(m.MX) > 0 {
			t.f("  MX: %s\n", strings.Join(m.MX, ", "))
		}
		if m.MTASTSTXT != "" {
			t.f("  MTA-STS: mode %s, mx %s, max_age %dd (%s)\n", m.MTASTSMode, strings.Join(m.MTASTSMX, " "), m.MTASTSMaxAge/86400, m.MTASTSTXT)
		}
		if m.TLSRPT != "" {
			t.f("  TLS-RPT: %s\n", m.TLSRPT)
		}
		for _, f := range m.Findings {
			textFinding(t, f, "    ")
		}
	}
	for _, fr := range r.Files {
		t.f("\n%s %s (%d bytes", t.c(cBold, "══ File"), t.c(cBold, fr.Name), fr.Size)
		if fr.Format != "" {
			t.f(", %s", fr.Format)
		}
		t.f(")\n")
		for _, e := range fr.Errors {
			t.f("  %s %s\n", t.c(cRed, "error:"), e)
		}
		for i, it := range fr.Items {
			t.f("\n  %s\n", t.c(cBold, fmt.Sprintf("[%d] %s", i+1, kindLabel(it.Kind))))
			textCert(t, it, "    ")
		}
	}
	if len(r.Services) > 0 {
		textSummary(t, r)
	}
	return t.err
}

func kindLabel(k string) string {
	switch k {
	case "x509-certificate":
		return "X.509 certificate"
	case "x509-csr":
		return "Certificate signing request"
	case "x509-crl":
		return "Certificate revocation list"
	case "public-key":
		return "Public key"
	case "private-key":
		return "Private key"
	case "ssh-public-key":
		return "SSH public key"
	case "ssh-certificate":
		return "SSH certificate"
	case "ssh-private-key":
		return "SSH private key"
	case "pkcs12":
		return "PKCS#12 container"
	case "dh-parameters":
		return "DH parameters"
	}
	return k
}

func textSummary(t *tw, r *model.ScanResult) {
	t.f("\n%s\n", t.c(cBold, "══ Summary"))
	t.f("  %-5s %-34s %-6s %-8s %-19s %-7s %s\n", "Grade", "Service", "Proto", "Newest", "PQ key exchange", "Cert", "Note")
	for _, s := range r.Services {
		kx := "-"
		if s.Quantum != nil {
			kx = string(s.Quantum.KeyExchange)
		}
		g := s.Grade
		if g == "" {
			g = "-"
		}
		days := "-"
		if s.CertDaysLeft != nil {
			days = fmt.Sprintf("%dd", *s.CertDaysLeft)
		}
		note := s.Error
		if note == "" && len(s.Findings) > 0 && s.Findings[0].Severity.Rank() >= model.SevMedium.Rank() {
			note = s.Findings[0].Title
		}
		ver := s.TLSVersion
		if ver == "" {
			ver = "-"
		}
		t.f("  %-5s %-34s %-6s %-8s %-19s %-7s %s\n", t.c(gradeColor(g), g), fmt.Sprintf("%s:%d", s.Host, s.Port), s.Protocol,
			t.c(versionColor(ver), ver), t.c(quantumColor(model.Quantum(kx)), kx), days, note)
	}
	if st := r.Stats; st != nil {
		t.f("\n  %s %d services", t.c(cBold, "Counters:"), st.Services)
		for _, p := range []string{"tls", "ssh", "closed", "unknown"} {
			if n := st.ByProtocol[p]; n > 0 {
				t.f(", %d %s", n, p)
			}
		}
		t.f("\n  TLS versions accepted:")
		for _, v := range []string{"TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0", "SSLv3", "SSLv2"} {
			n := st.ByTLSVersion[v]
			col := ""
			if n > 0 {
				col = versionColor(v)
			}
			t.f("  %s", t.c(col, fmt.Sprintf("%s: %d", v, n)))
		}
		t.f("\n  Newest version per service:")
		for _, v := range []string{"TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0", "SSLv3", "SSLv2"} {
			if n := st.ByBestTLS[v]; n > 0 {
				t.f("  %s: %d", v, n)
			}
		}
		t.f("\n  Grades:")
		for _, g := range []string{"A+", "A", "A-", "B", "C", "D", "E", "F", "T", "M"} {
			if n := st.ByGrade[g]; n > 0 {
				t.f("  %s: %d", t.c(gradeColor(g), g), n)
			}
		}
		t.f("\n  PQ key exchange: %d/%d   Expired certificates: %d   Expiring (within limits): %d\n", st.PQKeyExchange, st.ByProtocol["tls"]+st.ByProtocol["ssh"], st.Expired, st.ExpiringSoon)
		if len(st.Vulnerable) > 0 {
			var parts []string
			for name, n := range st.Vulnerable {
				parts = append(parts, fmt.Sprintf("%s: %d", name, n))
			}
			sort.Strings(parts)
			t.f("  Vulnerable services: %s\n", strings.Join(parts, ", "))
		}
	}
}

func textService(t *tw, s model.ServiceResult) {
	t.f("\n%s %s:%d", t.c(cBold, "══"), t.c(cBold, s.Host), s.Port)
	if s.Service != "" {
		t.f("/%s", s.Service)
	}
	if s.IP != "" && s.IP != s.Host {
		t.f(" (%s)", s.IP)
	}
	t.f(" — %s", strings.ToUpper(s.Protocol))
	if s.TLSVersion != "" {
		t.f(" %s", t.c(cBold+versionColor(s.TLSVersion), s.TLSVersion))
	}
	if s.Grade != "" {
		t.f("  grade %s", t.c(cBold+gradeColor(s.Grade), s.Grade))
		if s.GradeIfTrusted != "" {
			t.f(" (%s if trusted)", s.GradeIfTrusted)
		}
	}
	if s.CertDaysLeft != nil {
		col := ""
		if *s.CertDaysLeft < 0 {
			col = cRed
		} else if expiryWarned(s.Findings) {
			col = cYellow
		}
		t.f("  cert %s", t.c(col, fmt.Sprintf("%dd", *s.CertDaysLeft)))
	}
	t.f("  [%s]\n", s.Duration)
	if len(s.GradeCaps) > 0 {
		t.f("  %s %s\n", t.c(cDim, "Grade limited by:"), strings.Join(s.GradeCaps, "; "))
	}
	if s.Error != "" {
		t.f("  %s %s\n", t.c(cRed, "error:"), s.Error)
	}
	if s.Quantum != nil {
		na := func(q model.Quantum) string {
			if q == "" {
				return "n/a"
			}
			return string(q)
		}
		t.f("  Quantum readiness: key exchange %s, authentication %s\n    %s\n",
			t.c(quantumColor(s.Quantum.KeyExchange), na(s.Quantum.KeyExchange)),
			t.c(quantumColor(s.Quantum.Authentication), na(s.Quantum.Authentication)), s.Quantum.Verdict)
	}
	if s.RDP != nil {
		textRDP(t, s.RDP)
	}
	if s.TLS != nil {
		textTLS(t, s.TLS)
	}
	if s.SSH != nil {
		textSSH(t, s.SSH)
	}
	if s.IKE != nil {
		textIKE(t, s.IKE)
	}
	if s.DNS != nil {
		textDNS(t, s.DNS)
	}
	if len(s.Findings) > 0 {
		t.f("  %s\n", t.c(cBold, "Findings"))
		for _, f := range s.Findings {
			textFinding(t, f, "    ")
		}
	}
}

func textFinding(t *tw, f model.Finding, indent string) {
	t.f("%s%s %s", indent, t.c(sevColor(f.Severity), fmt.Sprintf("%-8s", strings.ToUpper(string(f.Severity)))), f.Title)
	if f.Detail != "" {
		t.f(" %s", t.c(cDim, "— "+f.Detail))
	}
	t.f("\n")
}

func textTLS(t *tw, r *model.TLSResult) {
	if r.StartTLS != "" {
		t.f("  STARTTLS: %s\n", r.StartTLS)
	}
	if r.SNI != "" {
		t.f("  SNI: %s\n", r.SNI)
	}
	t.f("  %s ", t.c(cBold, "Protocols:"))
	for _, p := range r.Protocols {
		col := cDim
		mark := "-"
		if p.Supported {
			mark = "+"
			col = cGreen
			if p.Version < 0x0303 {
				col = cRed
			}
		}
		t.f(" %s", t.c(col, mark+p.Name))
	}
	t.f("\n")
	if len(r.CipherSuites) > 0 {
		t.f("  %s\n", t.c(cBold, "Cipher suites:"))
		last := ""
		for _, cs := range r.CipherSuites {
			if cs.Protocol != last {
				last = cs.Protocol
				ord := ""
				if o, ok := r.ServerOrder[cs.Protocol]; ok {
					if o {
						ord = " (server order)"
					} else {
						ord = " (client order)"
					}
				}
				t.f("    %s%s\n", t.c(cBold, cs.Protocol), ord)
			}
			t.f("      %-48s %-11s %s", cs.Name, t.c(strengthColor(cs.Strength), cs.Strength), cs.KexDetail)
			if cs.Note != "" {
				t.f(" %s", t.c(cDim, "("+cs.Note+")"))
			}
			t.f("\n")
		}
	}
	if len(r.Groups) > 0 {
		t.f("  %s\n", t.c(cBold, "Key exchange groups (server preference order):"))
		for _, g := range r.Groups {
			t.f("      %-24s %-20s %-10s %s\n", g.Name, t.c(quantumColor(g.Quantum), string(g.Quantum)), t.c(strengthColor(g.Strength), g.Strength), g.Protocol)
		}
	}
	if len(r.SigSchemes) > 0 {
		t.f("  Signature schemes (TLS 1.2): %s\n", strings.Join(r.SigSchemes, ", "))
	}
	t.f("  Secure renegotiation: %s  Compression: %s  Fallback SCSV: %s  Ext. master secret: %s\n",
		yn(r.SecureReneg), yn(r.Compression), yn(r.FallbackSCSV), yn(r.ExtMasterSec))
	t.f("  Session tickets: %s  Heartbeat: %s  OCSP stapling: %s  ALPN: %s\n",
		yn(r.SessionTicket), yn(r.Heartbeat), yn(&r.OCSPStapled), strings.Join(r.ALPN, ","))
	if h := r.HTTP; h != nil {
		if h.Error != "" {
			t.f("  HTTP: %s\n", t.c(cDim, h.Error))
		} else {
			hsts := "none"
			if h.HSTS != "" {
				hsts = fmt.Sprintf("max-age %dd", h.HSTSMaxAge/86400)
				if h.HSTSSubdomains {
					hsts += ", includeSubDomains"
				}
				if h.HSTSPreload {
					hsts += ", preload"
				}
			}
			enc := h.ContentEncoding
			if enc == "" {
				enc = "none"
			}
			t.f("  HTTP: status %d  HSTS: %s  compression: %s  server: %s\n", h.Status, hsts, enc, h.Server)
		}
	}
	if len(r.Vulnerabilities) > 0 {
		t.f("  %s\n", t.c(cBold, "Vulnerabilities:"))
		for _, v := range r.Vulnerabilities {
			kind := "derived"
			if v.Active {
				kind = "probed"
			}
			name := v.Name
			if v.CVE != "" {
				name += " (" + v.CVE + ")"
			}
			t.f("      %-16s %-52s %-8s %s\n", t.c(vulnColor(v.Status), v.Status), name, kind, t.c(cDim, v.Detail))
		}
	}
	if len(r.Simulations) > 0 {
		t.f("  %s\n", t.c(cBold, "Client simulations:"))
		for _, sim := range r.Simulations {
			if sim.Error != "" {
				t.f("      %-34s %s\n", sim.Client, t.c(cRed, sim.Error))
				continue
			}
			t.f("      %-34s %-8s %-46s %s\n", sim.Client, sim.Protocol, sim.Cipher, t.c(quantumColor(sim.Quantum), sim.Group))
		}
	}
	t.f("  Chain trusted: %s  Hostname match: %s", yn(r.ChainTrusted), yn(r.HostnameMatch))
	if r.ChainError != "" {
		t.f("  %s", t.c(cDim, "("+r.ChainError+")"))
	}
	t.f("\n")
	for ci, ch := range r.Chains {
		t.f("  %s\n", t.c(cBold, fmt.Sprintf("Certificate chain %d:", ci+1)))
		for _, c := range ch {
			t.f("    %s\n", t.c(cMag, fmt.Sprintf("#%d %s", c.ChainIndex, c.Subject)))
			textCert(t, c, "      ")
		}
	}
}

func textSSH(t *tw, r *model.SSHResult) {
	t.f("  Banner: %s\n", r.Banner)
	t.f("  Strict KEX (Terrapin fix): %v\n", r.StrictKex)
	list := func(title string, algs []model.SSHAlgorithm) {
		t.f("  %s\n", t.c(cBold, title))
		for _, a := range algs {
			t.f("      %-44s %-11s %-20s %s\n", a.Name, t.c(strengthColor(a.Strength), a.Strength), t.c(quantumColor(a.Quantum), string(a.Quantum)), t.c(cDim, a.Note))
		}
	}
	list("Key exchange:", r.KexAlgorithms)
	list("Host key algorithms:", r.HostKeyAlgs)
	list("Ciphers:", r.Ciphers)
	list("MACs:", r.MACs)
	if len(r.Compression) > 0 {
		t.f("  Compression: %s\n", strings.Join(r.Compression, ", "))
	}
	for _, hk := range r.HostKeys {
		t.f("  %s\n", t.c(cMag, "Host key: "+hk.Source))
		textCert(t, hk, "      ")
	}
	for _, e := range r.HostKeyErrors {
		t.f("  %s %s\n", t.c(cDim, "host key:"), e)
	}
}

func textCert(t *tw, c model.CertInfo, in string) {
	kv := func(k, v string) {
		if v != "" {
			t.f("%s%-15s %s\n", in, k+":", v)
		}
	}
	kv("Subject", c.Subject)
	kv("Issuer", c.Issuer)
	if len(c.SANs) > 0 {
		s := c.SANs
		if len(s) > 12 {
			s = append(append([]string(nil), s[:12]...), fmt.Sprintf("… %d more", len(c.SANs)-12))
		}
		kv("SANs", strings.Join(s, ", "))
	}
	kv("Serial", c.Serial)
	if c.NotBefore != nil && c.NotAfter != nil {
		v := c.NotBefore.Format("2006-01-02") + " → " + c.NotAfter.Format("2006-01-02")
		if c.DaysLeft != nil {
			if *c.DaysLeft < 0 {
				v += t.c(cRed, fmt.Sprintf(" (expired %d days ago)", -*c.DaysLeft))
			} else {
				col := ""
				if *c.DaysLeft < 30 {
					col = cYellow
				}
				v += t.c(col, fmt.Sprintf(" (%d days left)", *c.DaysLeft))
			}
		}
		kv("Validity", v)
	} else if c.NotAfter != nil {
		kv("Valid until", c.NotAfter.Format(time.RFC3339))
	}
	key := c.KeyAlgorithm
	if c.KeyBits > 0 {
		key += fmt.Sprintf(" %d bits", c.KeyBits)
	}
	if c.Curve != "" {
		key += " (" + c.Curve + ")"
	}
	if c.SecurityBits > 0 {
		key += fmt.Sprintf(", ~%d-bit security", c.SecurityBits)
	}
	if c.KeyQuantum != "" {
		key += " — " + t.c(quantumColor(c.KeyQuantum), string(c.KeyQuantum))
	}
	kv("Public key", key)
	if c.SignatureAlgorithm != "" {
		sig := c.SignatureAlgorithm
		if c.SigQuantum != "" {
			sig += " — " + t.c(quantumColor(c.SigQuantum), string(c.SigQuantum))
		}
		kv("Signature", sig)
	}
	var flags []string
	if c.IsCA {
		flags = append(flags, "CA")
	}
	if c.SelfSigned {
		flags = append(flags, "self-signed")
	}
	if c.Trusted != nil {
		if *c.Trusted {
			flags = append(flags, "trusted")
		} else {
			flags = append(flags, "untrusted")
		}
	}
	if c.MustStaple {
		flags = append(flags, "must-staple")
	}
	if c.SCTCount > 0 {
		flags = append(flags, fmt.Sprintf("%d SCTs", c.SCTCount))
	}
	if c.Encrypted != nil {
		if *c.Encrypted {
			flags = append(flags, "encrypted")
		} else {
			flags = append(flags, "UNENCRYPTED")
		}
	}
	kv("Flags", strings.Join(flags, ", "))
	kv("Key usage", strings.Join(append(append([]string(nil), c.KeyUsage...), c.ExtKeyUsage...), ", "))
	kv("SSH cert", strings.TrimSpace(c.SSHCertType+" "+c.SSHKeyID))
	kv("Principals", strings.Join(c.SSHPrincipals, ", "))
	kv("Signing CA", c.SSHCAKey)
	kv("Crit. options", strings.Join(c.SSHCritical, ", "))
	kv("Extensions", strings.Join(c.SSHExtensions, ", "))
	kv("Comment", c.Comment)
	kv("SHA-256", c.FingerprintSHA256)
	if !strings.HasPrefix(c.FingerprintSHA1, "MD5:") {
		kv("SHA-1", c.FingerprintSHA1)
	}
	kv("SPKI pin", c.SPKISHA256)
	for _, f := range c.Findings {
		if f.Severity == model.SevInfo && strings.HasPrefix(f.Title, "Quantum-vulnerable") {
			continue // already shown with the key
		}
		textFinding(t, f, in)
	}
}

// SortedSeverities returns counts by severity for summaries.
func SortedSeverities(f []model.Finding) []string {
	m := map[model.Severity]int{}
	for _, x := range f {
		m[x.Severity]++
	}
	var keys []model.Severity
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Rank() > keys[j].Rank() })
	var out []string
	for _, k := range keys {
		out = append(out, fmt.Sprintf("%d %s", m[k], k))
	}
	return out
}

func onOff(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func textRDP(t *tw, r *model.RDPResult) {
	t.f("  %s NLA required: %s  standard RDP security: %s\n", t.c(cBold, "RDP:"), onOff(r.NLARequired), onOff(r.StandardSecurity))
	for _, p := range r.Protocols {
		col := cDim
		if p.Supported {
			col = cGreen
			if p.Flag == 0 {
				col = cRed
			}
		}
		t.f("      %-32s %s %s\n", p.Name, t.c(col, onOff(p.Supported)), t.c(cDim, p.Detail))
	}
}

func textIKE(t *tw, r *model.IKEResult) {
	natt := ""
	if r.NATT {
		natt = " (NAT-T)"
	}
	t.f("  %s UDP %d%s  IKEv2: %s  IKEv1 main: %s  aggressive: %s  aggressive+PSK: %s\n", t.c(cBold, "IKE:"), r.Port, natt,
		onOff(r.IKEv2), onOff(r.IKEv1MainMode), onOff(r.IKEv1Aggressive), onOff(r.IKEv1AggressivePSK))
	t.f("  Preferred group: %s  cookie: %s  fragmentation: %s  intermediate: %s  CERTREQ CAs: %d\n",
		r.PreferredGroup, onOff(r.CookieRequired), onOff(r.Fragmentation), onOff(r.Intermediate), r.CertRequests)
	if len(r.VendorIDs) > 0 {
		t.f("  Vendor IDs: %s\n", strings.Join(r.VendorIDs, ", "))
	}
	for _, x := range r.Transforms {
		if !x.Supported {
			continue
		}
		t.f("      %-11s %-46s %-11s %s\n", x.Type, x.Name, t.c(strengthColor(x.Strength), x.Strength), t.c(quantumColor(x.Quantum), string(x.Quantum)))
	}
}

func textDNS(t *tw, r *model.DNSResult) {
	if r.Zone == "" {
		v := "—"
		if r.Validates != nil {
			v = onOff(*r.Validates)
		}
		t.f("  %s UDP: %s  TCP: %s  EDNS: %s  recursive: %s  open resolver: %s  validates DNSSEC: %s  version: %s\n", t.c(cBold, "DNS:"),
			onOff(r.UDP), onOff(r.TCP), onOff(r.EDNS), onOff(r.Recursive), onOff(r.OpenResolver), v, r.Version)
		return
	}
	t.f("  %s zone %s via %s  signed: %s  secure chain: %s", t.c(cBold, "DNSSEC:"), r.Zone, r.Resolver, onOff(r.Signed), onOff(r.Secure))
	if r.Denial != "" {
		t.f("  denial: %s", r.Denial)
		if r.Denial == "NSEC3" {
			t.f(" (iterations %d, salt %q, opt-out %s)", r.NSEC3Iter, r.NSEC3Salt, onOff(r.NSEC3OptOut))
		}
	}
	t.f("\n")
	for _, k := range r.Keys {
		t.f("      DNSKEY %-5d %s %-18s %4d bits %s\n", k.Tag, k.Role, k.AlgName, k.Bits, t.c(strengthColor(k.Strength), k.Strength))
	}
	for _, d := range r.DS {
		m := t.c(cRed, "does not match")
		if d.Matches {
			m = t.c(cGreen, "matches")
		}
		t.f("      DS     %-5d %s digest %s %s\n", d.Tag, fmt.Sprint(d.Algorithm), d.DigestName, m)
	}
	for _, sg := range r.Signatures {
		v := "—"
		if sg.Valid != nil {
			v = t.c(cGreen, "valid")
			if !*sg.Valid {
				v = t.c(cRed, "INVALID "+sg.Error)
			}
		}
		t.f("      RRSIG  %-6s key %-5d expires %s (%d days) %s\n", sg.Covers, sg.Tag, sg.Expiration.Format("2006-01-02 15:04"), sg.DaysLeft, v)
	}
	for _, ns := range r.Nameservers {
		t.f("      NS     %-30s %-15s UDP %s TCP %s serial %d recursion %s %s\n", ns.Name, ns.IP, onOff(ns.UDP), onOff(ns.TCP), ns.Serial, onOff(ns.Recursion), t.c(cDim, ns.Error))
	}
}
