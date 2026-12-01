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

	"github.com/rom/qcertchecker/internal/i18n"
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
	return WriteLang(w, r, format, color, "en")
}

// WriteLang renders r in the given format and language ("en", "sv").
// Labels, enum values and finding titles are translated; finding details
// and server-provided strings stay in English. JSON and CSV are always
// machine-readable English.
func WriteLang(w io.Writer, r *model.ScanResult, format string, color bool, lang string) error {
	lang = i18n.Normalize(lang)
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
		return writeMarkdown(w, r, lang)
	case "html":
		return writeHTML(w, r, lang)
	case "pdf":
		_, err := w.Write(PDFLang(r, lang))
		return err
	case "text", "txt", "":
		return writeText(w, r, color, lang)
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
	lang  string
	err   error
}

// l translates a label or format string.
func (t *tw) l(s string) string { return i18n.T(t.lang, s) }

// on / yn render translated yes/no/— values.
func (t *tw) on(b bool) string  { return t.l(onOff(b)) }
func (t *tw) yn(b *bool) string { return t.l(yn(b)) }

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

func writeText(w io.Writer, r *model.ScanResult, color bool, lang string) error {
	t := &tw{w: w, color: color, lang: lang}
	t.f(t.l("%s %s — %s\n"), t.c(cBold, r.Tool), r.Version, r.Started.Format(time.RFC3339))
	for _, s := range r.Services {
		textService(t, s)
	}
	for _, m := range r.Mail {
		t.f(t.l("\n%s %s\n"), t.c(cBold, t.l("══ Mail domain")), t.c(cBold, m.Domain))
		if m.Error != "" {
			t.f(t.l("  %s %s\n"), t.c(cRed, t.l("error:")), m.Error)
		}
		if len(m.MX) > 0 {
			t.f(t.l("  MX: %s\n"), strings.Join(m.MX, ", "))
		}
		if m.MTASTSTXT != "" {
			t.f(t.l("  MTA-STS: mode %s, mx %s, max_age %dd (%s)\n"), m.MTASTSMode, strings.Join(m.MTASTSMX, " "), m.MTASTSMaxAge/86400, m.MTASTSTXT)
		}
		if m.TLSRPT != "" {
			t.f(t.l("  TLS-RPT: %s\n"), m.TLSRPT)
		}
		for _, f := range m.Findings {
			textFinding(t, f, "    ")
		}
	}
	for _, fr := range r.Files {
		t.f(t.l("\n%s %s (%d bytes"), t.c(cBold, t.l("══ File")), t.c(cBold, fr.Name), fr.Size)
		if fr.Format != "" {
			t.f(t.l(", %s"), fr.Format)
		}
		t.f("%s", t.l(")\n"))
		for _, e := range fr.Errors {
			t.f(t.l("  %s %s\n"), t.c(cRed, t.l("error:")), e)
		}
		for i, it := range fr.Items {
			t.f(t.l("\n  %s\n"), t.c(cBold, fmt.Sprintf("[%d] %s", i+1, t.l(kindLabel(it.Kind)))))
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
	t.f(t.l("\n%s\n"), t.c(cBold, t.l("══ Summary")))
	t.f(t.l("  %-5s %-34s %-6s %-8s %-19s %-7s %s\n"), t.l("Grade"), t.l("Service"), t.l("Proto"), t.l("Newest"), t.l("PQ key exchange"), t.l("Cert"), t.l("Note"))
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
			note = i18n.Title(t.lang, s.Findings[0].Title)
		}
		ver := s.TLSVersion
		if ver == "" {
			ver = "-"
		}
		t.f(t.l("  %-5s %-34s %-6s %-8s %-19s %-7s %s\n"), t.c(gradeColor(g), g), fmt.Sprintf("%s:%d", s.Host, s.Port), t.l(s.Protocol),
			t.c(versionColor(ver), ver), t.c(quantumColor(model.Quantum(kx)), t.l(kx)), days, note)
	}
	if st := r.Stats; st != nil {
		t.f(t.l("\n  %s %d services"), t.c(cBold, t.l("Counters:")), st.Services)
		for _, p := range []string{"tls", "ssh", "closed", "unknown"} {
			if n := st.ByProtocol[p]; n > 0 {
				t.f(t.l(", %d %s"), n, p)
			}
		}
		t.f("%s", t.l("\n  TLS versions accepted:"))
		for _, v := range []string{"TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0", "SSLv3", "SSLv2"} {
			n := st.ByTLSVersion[v]
			col := ""
			if n > 0 {
				col = versionColor(v)
			}
			t.f(t.l("  %s"), t.c(col, fmt.Sprintf("%s: %d", v, n)))
		}
		t.f("%s", t.l("\n  Newest version per service:"))
		for _, v := range []string{"TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0", "SSLv3", "SSLv2"} {
			if n := st.ByBestTLS[v]; n > 0 {
				t.f(t.l("  %s: %d"), v, n)
			}
		}
		t.f("%s", t.l("\n  Grades:"))
		for _, g := range []string{"A+", "A", "A-", "B", "C", "D", "E", "F", "T", "M"} {
			if n := st.ByGrade[g]; n > 0 {
				t.f(t.l("  %s: %d"), t.c(gradeColor(g), g), n)
			}
		}
		t.f(t.l("\n  PQ key exchange: %d/%d   Expired certificates: %d   Expiring (within limits): %d\n"), st.PQKeyExchange, st.PQApplicable, st.Expired, st.ExpiringSoon)
		if len(st.Vulnerable) > 0 {
			var parts []string
			for name, n := range st.Vulnerable {
				parts = append(parts, fmt.Sprintf("%s: %d", name, n))
			}
			sort.Strings(parts)
			t.f(t.l("  Vulnerable services: %s\n"), strings.Join(parts, ", "))
		}
	}
}

func textService(t *tw, s model.ServiceResult) {
	t.f(t.l("\n%s %s:%d"), t.c(cBold, t.l("══")), t.c(cBold, s.Host), s.Port)
	if s.Service != "" {
		t.f(t.l("/%s"), s.Service)
	}
	if s.IP != "" && s.IP != s.Host {
		t.f(t.l(" (%s)"), s.IP)
	}
	t.f(t.l(" — %s"), strings.ToUpper(s.Protocol))
	if s.TLSVersion != "" {
		t.f(t.l(" %s"), t.c(cBold+versionColor(s.TLSVersion), s.TLSVersion))
	}
	if s.Grade != "" {
		t.f(t.l("  grade %s"), t.c(cBold+gradeColor(s.Grade), s.Grade))
		if s.GradeIfTrusted != "" {
			t.f(t.l(" (%s if trusted)"), s.GradeIfTrusted)
		}
	}
	if s.CertDaysLeft != nil {
		col := ""
		if *s.CertDaysLeft < 0 {
			col = cRed
		} else if expiryWarned(s.Findings) {
			col = cYellow
		}
		t.f(t.l("  cert %s"), t.c(col, fmt.Sprintf("%dd", *s.CertDaysLeft)))
	}
	t.f(t.l("  [%s]\n"), s.Duration)
	if len(s.GradeCaps) > 0 {
		caps := make([]string, len(s.GradeCaps))
		for i, c := range s.GradeCaps {
			caps[i] = i18n.Title(t.lang, c)
		}
		t.f(t.l("  %s %s\n"), t.c(cDim, t.l("Grade limited by:")), strings.Join(caps, "; "))
	}
	if s.Error != "" {
		t.f(t.l("  %s %s\n"), t.c(cRed, t.l("error:")), s.Error)
	}
	if s.Quantum != nil {
		na := func(q model.Quantum) string {
			if q == "" {
				return t.l("n/a")
			}
			return t.l(string(q))
		}
		t.f(t.l("  Quantum readiness: key exchange %s, authentication %s\n    %s\n"),
			t.c(quantumColor(s.Quantum.KeyExchange), na(s.Quantum.KeyExchange)),
			t.c(quantumColor(s.Quantum.Authentication), na(s.Quantum.Authentication)), t.l(s.Quantum.Verdict))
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
	if s.SMB != nil {
		textSMB(t, s.SMB)
	}
	if s.KRB != nil {
		textKRB(t, s.KRB)
	}
	if s.SNMP != nil {
		textSNMP(t, s.SNMP)
	}
	if s.OpenVPN != nil {
		textOVPN(t, s.OpenVPN)
	}
	if s.WireGuard != nil {
		textWG(t, s.WireGuard)
	}
	if s.QUIC != nil {
		textQUIC(t, s.QUIC)
	}
	if s.NTS != nil {
		textNTS(t, s.NTS)
	}
	if s.IPMI != nil {
		textIPMI(t, s.IPMI)
	}
	if s.VNC != nil {
		textVNC(t, s.VNC)
	}
	if s.LDAP != nil {
		textLDAP(t, s.LDAP)
	}
	if s.MSSQL != nil {
		textMSSQL(t, s.MSSQL)
	}
	if s.RadSec != nil {
		textRadSec(t, s.RadSec)
	}
	if s.MongoDB != nil {
		textMongo(t, s.MongoDB)
	}
	if s.Redis != nil {
		textRedis(t, s.Redis)
	}
	if s.CAA != nil {
		textCAA(t, s.CAA)
	}
	if s.DANE != nil && len(s.DANE.Records) > 0 {
		textDANE(t, s.DANE)
	}
	if len(s.Findings) > 0 {
		t.f(t.l("  %s\n"), t.c(cBold, t.l("Findings")))
		for _, f := range s.Findings {
			textFinding(t, f, "    ")
		}
	}
}

func textFinding(t *tw, f model.Finding, indent string) {
	t.f("%s%s %s", indent, t.c(sevColor(f.Severity), fmt.Sprintf("%-8s", t.l(strings.ToUpper(string(f.Severity))))), i18n.Title(t.lang, f.Title))
	if f.Detail != "" {
		t.f(t.l(" %s"), t.c(cDim, "— "+f.Detail))
	}
	t.f("%s", t.l("\n"))
}

func textTLS(t *tw, r *model.TLSResult) {
	if r.StartTLS != "" {
		t.f(t.l("  STARTTLS: %s\n"), r.StartTLS)
	}
	if r.SNI != "" {
		t.f(t.l("  SNI: %s\n"), r.SNI)
	}
	t.f(t.l("  %s "), t.c(cBold, t.l("Protocols:")))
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
		t.f(t.l(" %s"), t.c(col, mark+p.Name))
	}
	t.f("%s", t.l("\n"))
	if len(r.CipherSuites) > 0 {
		t.f(t.l("  %s\n"), t.c(cBold, t.l("Cipher suites:")))
		last := ""
		for _, cs := range r.CipherSuites {
			if cs.Protocol != last {
				last = cs.Protocol
				ord := ""
				if o, ok := r.ServerOrder[cs.Protocol]; ok {
					if o {
						ord = t.l(" (server order)")
					} else {
						ord = t.l(" (client order)")
					}
				}
				t.f(t.l("    %s%s\n"), t.c(cBold, cs.Protocol), ord)
			}
			t.f(t.l("      %-48s %-11s %s"), cs.Name, t.c(strengthColor(cs.Strength), t.l(cs.Strength)), cs.KexDetail)
			if cs.Note != "" {
				t.f(t.l(" %s"), t.c(cDim, "("+cs.Note+")"))
			}
			t.f("%s", t.l("\n"))
		}
	}
	if len(r.Groups) > 0 {
		t.f(t.l("  %s\n"), t.c(cBold, t.l("Key exchange groups (server preference order):")))
		for _, g := range r.Groups {
			t.f(t.l("      %-24s %-20s %-10s %s\n"), g.Name, t.c(quantumColor(g.Quantum), t.l(string(g.Quantum))), t.c(strengthColor(g.Strength), t.l(g.Strength)), g.Protocol)
		}
	}
	if len(r.SigSchemes) > 0 {
		t.f(t.l("  Signature schemes (TLS 1.2): %s\n"), strings.Join(r.SigSchemes, ", "))
	}
	t.f(t.l("  Secure renegotiation: %s  Compression: %s  Fallback SCSV: %s  Ext. master secret: %s\n"),
		t.yn(r.SecureReneg), t.yn(r.Compression), t.yn(r.FallbackSCSV), t.yn(r.ExtMasterSec))
	t.f(t.l("  Session tickets: %s  Heartbeat: %s  OCSP stapling: %s  ALPN: %s\n"),
		t.yn(r.SessionTicket), t.yn(r.Heartbeat), t.yn(&r.OCSPStapled), strings.Join(r.ALPN, ","))
	if h := r.HTTP; h != nil {
		if h.Error != "" {
			t.f(t.l("  HTTP: %s\n"), t.c(cDim, h.Error))
		} else {
			hsts := t.l("none")
			if h.HSTS != "" {
				hsts = fmt.Sprintf(t.l("max-age %dd"), h.HSTSMaxAge/86400)
				if h.HSTSSubdomains {
					hsts += ", includeSubDomains"
				}
				if h.HSTSPreload {
					hsts += ", preload"
				}
			}
			enc := h.ContentEncoding
			if enc == "" {
				enc = t.l("none")
			}
			t.f(t.l("  HTTP: status %d  HSTS: %s  compression: %s  server: %s\n"), h.Status, hsts, enc, h.Server)
		}
	}
	if len(r.Vulnerabilities) > 0 {
		t.f(t.l("  %s\n"), t.c(cBold, t.l("Vulnerabilities:")))
		for _, v := range r.Vulnerabilities {
			kind := t.l("derived")
			if v.Active {
				kind = t.l("probed")
			}
			name := t.l(v.Name)
			if v.CVE != "" {
				name += " (" + v.CVE + ")"
			}
			t.f(t.l("      %-16s %-52s %-8s %s\n"), t.c(vulnColor(v.Status), t.l(v.Status)), name, kind, t.c(cDim, v.Detail))
		}
	}
	if len(r.Simulations) > 0 {
		t.f(t.l("  %s\n"), t.c(cBold, t.l("Client simulations:")))
		for _, sim := range r.Simulations {
			if sim.Error != "" {
				t.f(t.l("      %-34s %s\n"), sim.Client, t.c(cRed, sim.Error))
				continue
			}
			t.f(t.l("      %-34s %-8s %-46s %s\n"), sim.Client, sim.Protocol, sim.Cipher, t.c(quantumColor(sim.Quantum), sim.Group))
		}
	}
	t.f(t.l("  Chain trusted: %s  Hostname match: %s"), t.yn(r.ChainTrusted), t.yn(r.HostnameMatch))
	if r.ChainError != "" {
		t.f(t.l("  %s"), t.c(cDim, "("+r.ChainError+")"))
	}
	t.f("%s", t.l("\n"))
	textPKI(t, r)
	for _, m := range r.MissingIntermediates {
		t.f(t.l("  %s\n"), t.c(cYellow, t.l("Missing intermediate (fetched via AIA):")))
		textCert(t, m, "      ")
	}
	for ci, ch := range r.Chains {
		t.f(t.l("  %s\n"), t.c(cBold, fmt.Sprintf(t.l("Certificate chain %d:"), ci+1)))
		for _, c := range ch {
			t.f(t.l("    %s\n"), t.c(cMag, fmt.Sprintf("#%d %s", c.ChainIndex, c.Subject)))
			textCert(t, c, "      ")
		}
	}
}

func textSSH(t *tw, r *model.SSHResult) {
	t.f(t.l("  Banner: %s\n"), r.Banner)
	t.f(t.l("  Strict KEX (Terrapin fix): %v\n"), r.StrictKex)
	list := func(title string, algs []model.SSHAlgorithm) {
		t.f(t.l("  %s\n"), t.c(cBold, title))
		for _, a := range algs {
			t.f(t.l("      %-44s %-11s %-20s %s\n"), a.Name, t.c(strengthColor(a.Strength), t.l(a.Strength)), t.c(quantumColor(a.Quantum), t.l(string(a.Quantum))), t.c(cDim, a.Note))
		}
	}
	list(t.l("Key exchange:"), r.KexAlgorithms)
	list(t.l("Host key algorithms:"), r.HostKeyAlgs)
	list(t.l("Ciphers:"), r.Ciphers)
	list(t.l("MACs:"), r.MACs)
	if len(r.Compression) > 0 {
		t.f(t.l("  Compression: %s\n"), strings.Join(r.Compression, ", "))
	}
	for _, hk := range r.HostKeys {
		t.f(t.l("  %s\n"), t.c(cMag, "Host key: "+hk.Source))
		textCert(t, hk, "      ")
	}
	for _, e := range r.HostKeyErrors {
		t.f(t.l("  %s %s\n"), t.c(cDim, t.l("host key:")), e)
	}
}

func textCert(t *tw, c model.CertInfo, in string) {
	kv := func(k, v string) {
		if v != "" {
			t.f(t.l("%s%-15s %s\n"), in, k+":", v)
		}
	}
	kv(t.l("Subject"), c.Subject)
	kv(t.l("Issuer"), c.Issuer)
	if len(c.SANs) > 0 {
		s := c.SANs
		if len(s) > 12 {
			s = append(append([]string(nil), s[:12]...), fmt.Sprintf(t.l("… %d more"), len(c.SANs)-12))
		}
		kv(t.l("SANs"), strings.Join(s, ", "))
	}
	kv(t.l("Serial"), c.Serial)
	if c.NotBefore != nil && c.NotAfter != nil {
		v := c.NotBefore.Format("2006-01-02") + " → " + c.NotAfter.Format("2006-01-02")
		if c.DaysLeft != nil {
			if *c.DaysLeft < 0 {
				v += t.c(cRed, fmt.Sprintf(t.l(" (expired %d days ago)"), -*c.DaysLeft))
			} else {
				col := ""
				if *c.DaysLeft < 30 {
					col = cYellow
				}
				v += t.c(col, fmt.Sprintf(t.l(" (%d days left)"), *c.DaysLeft))
			}
		}
		kv(t.l("Validity"), v)
	} else if c.NotAfter != nil {
		kv(t.l("Valid until"), c.NotAfter.Format(time.RFC3339))
	}
	key := c.KeyAlgorithm
	if c.KeyBits > 0 {
		key += fmt.Sprintf(t.l(" %d bits"), c.KeyBits)
	}
	if c.Curve != "" {
		key += " (" + c.Curve + ")"
	}
	if c.SecurityBits > 0 {
		key += fmt.Sprintf(t.l(", ~%d-bit security"), c.SecurityBits)
	}
	if c.KeyQuantum != "" {
		key += " — " + t.c(quantumColor(c.KeyQuantum), t.l(string(c.KeyQuantum)))
	}
	kv(t.l("Public key"), key)
	if c.SignatureAlgorithm != "" {
		sig := c.SignatureAlgorithm
		if c.SigQuantum != "" {
			sig += " — " + t.c(quantumColor(c.SigQuantum), t.l(string(c.SigQuantum)))
		}
		kv(t.l("Signature"), sig)
	}
	var flags []string
	if c.IsCA {
		flags = append(flags, t.l("CA"))
	}
	if c.SelfSigned {
		flags = append(flags, t.l("self-signed"))
	}
	if c.Trusted != nil {
		if *c.Trusted {
			flags = append(flags, t.l("trusted"))
		} else {
			flags = append(flags, t.l("untrusted"))
		}
	}
	if c.MustStaple {
		flags = append(flags, t.l("must-staple"))
	}
	if c.SCTCount > 0 {
		flags = append(flags, fmt.Sprintf(t.l("%d SCTs"), c.SCTCount))
	}
	if c.Encrypted != nil {
		if *c.Encrypted {
			flags = append(flags, t.l("encrypted"))
		} else {
			flags = append(flags, t.l("UNENCRYPTED"))
		}
	}
	kv(t.l("Flags"), strings.Join(flags, ", "))
	kv(t.l("Key usage"), strings.Join(append(append([]string(nil), c.KeyUsage...), c.ExtKeyUsage...), ", "))
	kv(t.l("SSH cert"), strings.TrimSpace(c.SSHCertType+" "+c.SSHKeyID))
	kv(t.l("Principals"), strings.Join(c.SSHPrincipals, ", "))
	kv(t.l("Signing CA"), c.SSHCAKey)
	kv(t.l("Crit. options"), strings.Join(c.SSHCritical, ", "))
	kv(t.l("Extensions"), strings.Join(c.SSHExtensions, ", "))
	kv(t.l("Comment"), c.Comment)
	kv(t.l("SHA-256"), c.FingerprintSHA256)
	if !strings.HasPrefix(c.FingerprintSHA1, "MD5:") {
		kv(t.l("SHA-1"), c.FingerprintSHA1)
	}
	kv(t.l("SPKI pin"), c.SPKISHA256)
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
	t.f(t.l("  %s NLA required: %s  standard RDP security: %s\n"), t.c(cBold, t.l("RDP:")), t.on(r.NLARequired), t.on(r.StandardSecurity))
	for _, p := range r.Protocols {
		col := cDim
		if p.Supported {
			col = cGreen
			if p.Flag == 0 {
				col = cRed
			}
		}
		t.f(t.l("      %-32s %s %s\n"), p.Name, t.c(col, t.on(p.Supported)), t.c(cDim, p.Detail))
	}
}

func textIKE(t *tw, r *model.IKEResult) {
	natt := ""
	if r.NATT {
		natt = " (NAT-T)"
	}
	t.f(t.l("  %s UDP %d%s  IKEv2: %s  IKEv1 main: %s  aggressive: %s  aggressive+PSK: %s\n"), t.c(cBold, t.l("IKE:")), r.Port, natt,
		t.on(r.IKEv2), t.on(r.IKEv1MainMode), t.on(r.IKEv1Aggressive), t.on(r.IKEv1AggressivePSK))
	t.f(t.l("  Preferred group: %s  cookie: %s  fragmentation: %s  intermediate: %s  CERTREQ CAs: %d\n"),
		r.PreferredGroup, t.on(r.CookieRequired), t.on(r.Fragmentation), t.on(r.Intermediate), r.CertRequests)
	if len(r.VendorIDs) > 0 {
		t.f(t.l("  Vendor IDs: %s\n"), strings.Join(r.VendorIDs, ", "))
	}
	for _, x := range r.Transforms {
		if !x.Supported {
			continue
		}
		t.f(t.l("      %-11s %-46s %-11s %s\n"), x.Type, x.Name, t.c(strengthColor(x.Strength), t.l(x.Strength)), t.c(quantumColor(x.Quantum), t.l(string(x.Quantum))))
	}
}

func textDNS(t *tw, r *model.DNSResult) {
	if r.Zone == "" {
		v := "—"
		if r.Validates != nil {
			v = t.on(*r.Validates)
		}
		t.f(t.l("  %s UDP: %s  TCP: %s  EDNS: %s  recursive: %s  open resolver: %s  validates DNSSEC: %s  version: %s\n"), t.c(cBold, t.l("DNS:")),
			t.on(r.UDP), t.on(r.TCP), t.on(r.EDNS), t.on(r.Recursive), t.on(r.OpenResolver), v, r.Version)
		return
	}
	t.f(t.l("  %s zone %s via %s  signed: %s  secure chain: %s"), t.c(cBold, t.l("DNSSEC:")), r.Zone, r.Resolver, t.on(r.Signed), t.on(r.Secure))
	if r.Denial != "" {
		t.f(t.l("  denial: %s"), r.Denial)
		if r.Denial == "NSEC3" {
			t.f(t.l(" (iterations %d, salt %q, opt-out %s)"), r.NSEC3Iter, r.NSEC3Salt, t.on(r.NSEC3OptOut))
		}
	}
	t.f("%s", t.l("\n"))
	for _, k := range r.Keys {
		t.f(t.l("      DNSKEY %-5d %s %-18s %4d bits %s\n"), k.Tag, k.Role, k.AlgName, k.Bits, t.c(strengthColor(k.Strength), t.l(k.Strength)))
	}
	for _, d := range r.DS {
		m := t.c(cRed, t.l("does not match"))
		if d.Matches {
			m = t.c(cGreen, t.l("matches"))
		}
		t.f(t.l("      DS     %-5d %s digest %s %s\n"), d.Tag, fmt.Sprint(d.Algorithm), d.DigestName, m)
	}
	for _, sg := range r.Signatures {
		v := "—"
		if sg.Valid != nil {
			v = t.c(cGreen, t.l("valid"))
			if !*sg.Valid {
				v = t.c(cRed, t.l("INVALID")+" "+sg.Error)
			}
		}
		t.f(t.l("      RRSIG  %-6s key %-5d expires %s (%d days) %s\n"), sg.Covers, sg.Tag, sg.Expiration.Format("2006-01-02 15:04"), sg.DaysLeft, v)
	}
	for _, ns := range r.Nameservers {
		t.f(t.l("      NS     %-30s %-15s UDP %s TCP %s serial %d recursion %s %s\n"), ns.Name, ns.IP, t.on(ns.UDP), t.on(ns.TCP), ns.Serial, t.on(ns.Recursion), t.c(cDim, ns.Error))
	}
}

func textSMB(t *tw, r *model.SMBResult) {
	t.f(t.l("  %s max dialect %s  signing enabled: %s  required: %s  encryption: %s\n"), t.c(cBold, t.l("SMB:")),
		r.MaxDialect, t.on(r.SigningEnabled), t.on(r.SigningRequired), t.on(r.EncryptionCap))
	for _, d := range r.Dialects {
		col := cDim
		if d.Supported {
			col = cGreen
			if d.Code == 0 {
				col = cRed
			}
		}
		t.f("      %-22s %s\n", d.Name, t.c(col, t.on(d.Supported)))
	}
	kv := func(k, v string) {
		if v != "" {
			t.f("  %-24s %s\n", t.l(k)+":", v)
		}
	}
	kv("Ciphers", strings.Join(r.Ciphers, ", "))
	kv("Signing algorithms", strings.Join(r.SigningAlgorithms, ", "))
	kv("Pre-auth integrity", r.PreauthIntegrity)
	kv("Compression", strings.Join(r.Compression, ", "))
	kv("Auth mechanisms", strings.Join(r.AuthMechanisms, ", "))
	kv("NetBIOS computer", r.NetBIOSComputer)
	kv("NetBIOS domain", r.NetBIOSDomain)
	kv("DNS computer", r.DNSComputer)
	kv("DNS domain", r.DNSDomain)
	kv("OS version", r.OSVersion)
	kv("Server GUID", r.ServerGUID)
}

func textKRB(t *tw, r *model.KerberosResult) {
	pre := "—"
	if r.PreauthRequired != nil {
		pre = t.on(*r.PreauthRequired)
	}
	t.f(t.l("  %s realm %s  principal %s (%s)  transport %s  pre-auth required: %s\n"), t.c(cBold, t.l("Kerberos:")),
		r.Realm, r.Principal, r.PrincipalStatus, r.Transport, pre)
	if r.ClockSkew != "" {
		t.f(t.l("  KDC time %s (skew %s)\n"), r.ServerTime, r.ClockSkew)
	}
	if len(r.PreauthEtypes) > 0 {
		t.f(t.l("  Pre-auth etypes: %s  salt: %s\n"), strings.Join(r.PreauthEtypes, ", "), r.Salt)
	}
	for _, e := range r.Etypes {
		if !e.Supported {
			continue
		}
		t.f("      %-30s %-11s %s\n", e.Name, t.c(strengthColor(e.Strength), t.l(e.Strength)), t.c(cDim, e.Note))
	}
}

func textSNMP(t *tw, r *model.SNMPResult) {
	t.f(t.l("  %s v3 %s  v1 communities: %s  v2c communities: %s\n"), t.c(cBold, t.l("SNMP:")), t.on(r.V3),
		dash(strings.Join(r.V1Communities, ", ")), dash(strings.Join(r.V2cCommunities, ", ")))
	if r.EngineID != "" {
		t.f(t.l("  Engine ID %s (%s, %s %s)  boots %d  uptime %s\n"), r.EngineID, r.EngineEnterprise, r.EngineFormat, r.EngineData, r.EngineBoots, r.EngineUptime)
	}
	if r.SysDescr != "" {
		t.f("  %-24s %s\n", t.l("sysDescr")+":", r.SysDescr)
	}
}

func textOVPN(t *tw, r *model.OpenVPNResult) {
	t.f(t.l("  %s transport %s  answers unauthenticated reset: %s  TLS analysed: %s\n"), t.c(cBold, t.l("OpenVPN:")),
		strings.ToUpper(r.Transport), t.on(r.Responded), t.on(r.TLSScanned))
	if r.Error != "" {
		t.f("  %s\n", t.c(cDim, r.Error))
	}
}

func dash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func textWG(t *tw, r *model.WireGuardResult) {
	t.f(t.l("  %s state %s  authenticated probe: %s  preshared key: %s\n"), t.c(cBold, t.l("WireGuard:")), t.l(r.State), t.on(r.Authenticated), t.on(r.PSK))
	if r.PeerKey != "" {
		t.f(t.l("  Server public key %s\n"), r.PeerKey)
	}
	if r.Error != "" {
		t.f("  %s\n", t.c(cDim, r.Error))
	}
}

func textQUIC(t *tw, r *model.QUICResult) {
	t.f(t.l("  %s handshake: %s  ALPN: %s  Retry: %s\n"), t.c(cBold, t.l("QUIC:")), t.on(r.Handshake), dash(r.ALPN), t.on(r.Retry))
	if len(r.Versions) > 0 {
		t.f(t.l("  Versions: %s\n"), strings.Join(r.Versions, ", "))
	}
	if len(r.TransportParams) > 0 {
		var keys []string
		for k := range r.TransportParams {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			parts = append(parts, k+"="+r.TransportParams[k])
		}
		t.f(t.l("  Transport parameters: %s\n"), strings.Join(parts, ", "))
	}
	if r.Error != "" {
		t.f("  %s\n", t.c(cDim, r.Error))
	}
}

func textNTS(t *tw, r *model.NTSResult) {
	t.f(t.l("  %s next protocol %s  AEAD %s  cookies %d (%d bytes)\n"), t.c(cBold, t.l("NTS-KE:")), dash(strings.Join(r.NextProtocols, ", ")), dash(r.AEAD), r.Cookies, r.CookieSize)
	if len(r.AEADSupported) > 0 {
		t.f(t.l("  AEAD algorithms accepted: %s\n"), strings.Join(r.AEADSupported, ", "))
	}
	if r.NTPServer != "" || r.NTPPort != 0 {
		t.f(t.l("  NTP server %s port %d\n"), dash(r.NTPServer), r.NTPPort)
	}
	if r.Error != "" {
		t.f("  %s\n", t.c(cDim, r.Error))
	}
}

func textIPMI(t *tw, r *model.IPMIResult) {
	t.f(t.l("  %s IPMI 1.5 %s  IPMI 2.0 %s  vendor %s\n"), t.c(cBold, t.l("IPMI:")), t.on(r.IPMI15), t.on(r.IPMI20), dash(r.Vendor))
	t.f(t.l("  Auth types: %s  anonymous login: %s  null users: %s  per-message auth disabled: %s  KG set: %s\n"),
		dash(strings.Join(r.AuthTypes, ", ")), t.on(r.AnonymousLogin), t.on(r.NullUsers), t.on(r.PerMessageAuthDisabled), t.on(r.KGSet))
}

func textVNC(t *tw, r *model.VNCResult) {
	t.f(t.l("  %s RFB %s\n"), t.c(cBold, t.l("VNC:")), r.Version)
	for _, st := range r.Security {
		col := cGreen
		switch st.Rating {
		case "no authentication", "weak, unencrypted":
			col = cRed
		case "anonymous TLS", "proprietary encryption", "unknown":
			col = cYellow
		}
		t.f("      %-48s %s\n", st.Name, t.c(col, t.l(st.Rating)))
	}
}

func textLDAP(t *tw, r *model.LDAPResult) {
	t.f(t.l("  %s %s  StartTLS advertised: %s  anonymous bind: %s\n"), t.c(cBold, t.l("LDAP:")), dash(r.Vendor), t.on(r.StartTLS), dash(t.l(r.AnonymousBind)))
	kv := func(k, v string) {
		if v != "" {
			t.f("  %-24s %s\n", t.l(k)+":", v)
		}
	}
	kv("Versions", strings.Join(r.Versions, ", "))
	kv("SASL mechanisms", strings.Join(r.SASLMechanisms, ", "))
	kv("Naming contexts", strings.Join(r.NamingContexts, "; "))
	kv("DNS host name", r.DNSHostName)
	kv("Domain level", r.DomainLevel)
	kv("Forest level", r.ForestLevel)
	kv("DC level", r.DCLevel)
}

func textMSSQL(t *tw, r *model.MSSQLResult) {
	t.f(t.l("  %s %s %s  encryption: %s  TDS 8.0: %s  strict only: %s\n"), t.c(cBold, t.l("SQL Server:")), dash(r.Product), r.Version, dash(t.l(r.Encryption)), t.on(r.TDS8), t.on(r.StrictOnly))
	if r.Error != "" {
		t.f("  %s\n", t.c(cDim, r.Error))
	}
}

func textRadSec(t *tw, r *model.RadSecResult) {
	t.f(t.l("  %s client certificate required: %s  RADIUS/1.1: %s\n"), t.c(cBold, t.l("RadSec:")), t.on(r.ClientCertRequested), t.on(r.RADIUS11))
	if len(r.AcceptableCAs) > 0 {
		t.f(t.l("  Accepted client CAs: %s\n"), strings.Join(r.AcceptableCAs, "; "))
	}
}

func boolp(b *bool) string {
	if b == nil {
		return "—"
	}
	if *b {
		return "yes"
	}
	return "no"
}

func textMongo(t *tw, r *model.MongoDBResult) {
	t.f(t.l("  %s version %s (wire %d)  TLS: %s  unencrypted: %s  client cert requested: %s  auth required: %s\n"), t.c(cBold, t.l("MongoDB:")),
		dash(r.Version), r.MaxWireVersion, t.on(r.TLS), t.on(r.Plaintext), t.on(r.ClientCertRequested), t.l(boolp(r.AuthRequired)))
	if r.ReplicaSet != "" {
		t.f(t.l("  Replica set %s\n"), r.ReplicaSet)
	}
	if r.Error != "" {
		t.f("  %s\n", t.c(cDim, r.Error))
	}
}

func textRedis(t *tw, r *model.RedisResult) {
	name := r.Server
	if name == "" {
		name = "Redis"
	}
	t.f(t.l("  %s %s %s  TLS: %s  unencrypted: %s  client cert requested: %s  auth required: %s  PING: %s\n"), t.c(cBold, name+":"),
		r.Version, r.Mode, t.on(r.TLS), t.on(r.Plaintext), t.on(r.ClientCertRequested), t.l(boolp(r.AuthRequired)), dash(r.Reply))
	if r.Error != "" {
		t.f("  %s\n", t.c(cDim, r.Error))
	}
}

func textCAA(t *tw, c *model.CAAResult) {
	if c.Error != "" {
		t.f("  %s %s\n", t.c(cBold, "CAA:"), t.c(cDim, c.Error))
		return
	}
	if !c.Found {
		t.f(t.l("  %s none for %s\n"), t.c(cBold, "CAA:"), c.Name)
		return
	}
	auth := "—"
	if c.Authorized != nil {
		auth = t.on(*c.Authorized)
	}
	t.f(t.l("  %s at %s  DNSSEC: %s  issuing CA authorized: %s\n"), t.c(cBold, "CAA:"), c.FoundAt, t.on(c.DNSSEC), auth)
	for _, r := range c.Records {
		crit := ""
		if r.Critical {
			crit = " (critical)"
		}
		t.f("      %-10s %s%s\n", r.Tag, r.Value, crit)
	}
}

func textDANE(t *tw, d *model.DANEResult) {
	t.f(t.l("  %s %s  DNSSEC: %s  matches: %s\n"), t.c(cBold, "TLSA:"), d.Name, t.on(d.DNSSEC), t.on(d.Matched))
	for _, r := range d.Records {
		data := r.Data
		if len(data) > 24 {
			data = data[:24] + "…"
		}
		col := cRed
		if r.Matches {
			col = cGreen
		}
		t.f("      %d %d %d %-48s %s\n", r.Usage, r.Selector, r.MatchingType, data, t.c(col, t.on(r.Matches)))
	}
}

func textPKI(t *tw, r *model.TLSResult) {
	if rv := r.Revocation; rv != nil {
		if o := rv.OCSP; o != nil {
			if o.Error != "" {
				t.f(t.l("  OCSP: %s %s\n"), o.URL, t.c(cRed, o.Error))
			} else {
				col := cGreen
				if o.Status != "good" {
					col = cRed
				}
				next := "—"
				if o.NextUpdate != nil {
					next = o.NextUpdate.Format("2006-01-02 15:04")
				}
				t.f(t.l("  OCSP: %s  status %s  signed by %s (valid %s)  next update %s  %d ms\n"), o.URL, t.c(col, t.l(o.Status)), dash(t.l(o.Signer)), t.on(o.SignatureValid), next, o.ResponseMs)
			}
		}
		if c := rv.CRL; c != nil {
			if c.Error != "" {
				t.f(t.l("  CRL: %s %s\n"), c.URL, t.c(cRed, c.Error))
			} else {
				next := "—"
				if c.NextUpdate != nil {
					next = c.NextUpdate.Format("2006-01-02 15:04")
				}
				t.f(t.l("  CRL: %s  %d entries, %d KB  revoked: %s  signature valid: %s  next update %s\n"), c.URL, c.Entries, c.Size/1024, t.on(c.Revoked), t.on(c.SignatureValid), next)
			}
		}
		if rv.MustStaple {
			t.f(t.l("  OCSP Must-Staple: yes  stapled: %s\n"), t.on(rv.Stapled))
		}
	}
	if c := r.CT; c != nil {
		t.f(t.l("  CT: %d embedded + %d TLS SCTs from %d logs (%d required, %d-day certificate)\n"), c.Embedded, c.TLSExtension, len(c.Logs), c.Required, c.LifetimeDays)
		if s := c.Search; s != nil && s.Error == "" {
			t.f(t.l("  CT logs (crt.sh, %d days, %s): %d certificates\n"), s.Days, s.Domain, s.Total)
			for _, i := range s.Issuers {
				t.f("      %4d  %s\n", i.Count, i.Issuer)
			}
		}
	}
}
