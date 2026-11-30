package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"strings"

	"github.com/rom/qcertchecker/internal/model"
)

// writeCSV emits one row per finding (plus one row per service/item with no
// findings) — the shape most useful for spreadsheets and ticketing.
func writeCSV(w io.Writer, r *model.ScanResult) error {
	cw := csv.NewWriter(w)
	cw.Write([]string{"location", "protocol", "grade", "pq_key_exchange", "severity", "category", "title", "detail"})
	for _, s := range r.Services {
		loc := fmt.Sprintf("%s:%d", s.Host, s.Port)
		pq := ""
		if s.Quantum != nil {
			pq = string(s.Quantum.KeyExchange)
		}
		if s.Error != "" {
			cw.Write([]string{loc, s.Protocol, s.Grade, pq, "info", "error", "Scan error", s.Error})
		}
		if len(s.Findings) == 0 && s.Error == "" {
			cw.Write([]string{loc, s.Protocol, s.Grade, pq, "", "", "", ""})
		}
		for _, f := range s.Findings {
			cw.Write([]string{loc, s.Protocol, s.Grade, pq, string(f.Severity), f.Category, f.Title, f.Detail})
		}
	}
	for _, fr := range r.Files {
		for _, e := range fr.Errors {
			cw.Write([]string{fr.Name, "file", "", "", "info", "error", "Parse error", e})
		}
		for i, it := range fr.Items {
			loc := fmt.Sprintf("%s#%d (%s %s)", fr.Name, i+1, kindLabel(it.Kind), it.KeyAlgorithm)
			if len(it.Findings) == 0 {
				cw.Write([]string{loc, "file", "", string(it.KeyQuantum), "", "", "", ""})
			}
			for _, f := range it.Findings {
				cw.Write([]string{loc, "file", "", string(it.KeyQuantum), string(f.Severity), f.Category, f.Title, f.Detail})
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

func mdEsc(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ", "<", "&lt;", ">", "&gt;").Replace(s)
}

func writeMarkdown(w io.Writer, r *model.ScanResult) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s report\n\n_%s %s — %s_\n\n", r.Tool, r.Tool, r.Version, r.Started.Format("2006-01-02 15:04 MST"))
	if len(r.Services) > 0 {
		b.WriteString("## Summary\n\n| Service | Protocol | Grade | PQ key exchange | Worst finding |\n|---|---|---|---|---|\n")
		for _, s := range r.Services {
			pq, worst := "", ""
			if s.Quantum != nil {
				pq = string(s.Quantum.KeyExchange)
			}
			if len(s.Findings) > 0 {
				worst = string(s.Findings[0].Severity) + ": " + s.Findings[0].Title
			}
			if s.Error != "" && worst == "" {
				worst = "error: " + s.Error
			}
			fmt.Fprintf(&b, "| %s:%d | %s | %s | %s | %s |\n", mdEsc(s.Host), s.Port, s.Protocol, s.Grade, pq, mdEsc(worst))
		}
		b.WriteString("\n")
	}
	for _, s := range r.Services {
		fmt.Fprintf(&b, "## %s:%d (%s)", mdEsc(s.Host), s.Port, strings.ToUpper(s.Protocol))
		if s.Grade != "" {
			fmt.Fprintf(&b, " — grade **%s**", s.Grade)
		}
		b.WriteString("\n\n")
		if s.Error != "" {
			fmt.Fprintf(&b, "> Error: %s\n\n", mdEsc(s.Error))
		}
		if s.Quantum != nil {
			fmt.Fprintf(&b, "**Quantum readiness:** key exchange `%s`, authentication `%s`. %s\n\n", s.Quantum.KeyExchange, s.Quantum.Authentication, s.Quantum.Verdict)
		}
		mdFindings(&b, s.Findings)
		if t := s.TLS; t != nil {
			var sup []string
			for _, p := range t.Protocols {
				if p.Supported {
					sup = append(sup, p.Name)
				}
			}
			fmt.Fprintf(&b, "**Protocols:** %s\n\n", strings.Join(sup, ", "))
			if len(t.CipherSuites) > 0 {
				b.WriteString("| Protocol | Cipher suite | Strength | Key exchange | Note |\n|---|---|---|---|---|\n")
				for _, cs := range t.CipherSuites {
					fmt.Fprintf(&b, "| %s | `%s` | %s | %s | %s |\n", cs.Protocol, cs.Name, cs.Strength, mdEsc(cs.KexDetail), mdEsc(cs.Note))
				}
				b.WriteString("\n")
			}
			if len(t.Groups) > 0 {
				b.WriteString("| Group | Quantum | Strength |\n|---|---|---|\n")
				for _, g := range t.Groups {
					fmt.Fprintf(&b, "| %s | %s | %s |\n", g.Name, g.Quantum, g.Strength)
				}
				b.WriteString("\n")
			}
			for ci, ch := range t.Chains {
				fmt.Fprintf(&b, "### Certificate chain %d\n\n", ci+1)
				for _, c := range ch {
					mdCert(&b, c)
				}
			}
		}
		if h := s.SSH; h != nil {
			fmt.Fprintf(&b, "**Banner:** `%s` · strict KEX: %v\n\n", mdEsc(h.Banner), h.StrictKex)
			for _, sec := range []struct {
				n string
				a []model.SSHAlgorithm
			}{{"Key exchange", h.KexAlgorithms}, {"Host key", h.HostKeyAlgs}, {"Cipher", h.Ciphers}, {"MAC", h.MACs}} {
				fmt.Fprintf(&b, "| %s | Strength | Quantum | Note |\n|---|---|---|---|\n", sec.n)
				for _, a := range sec.a {
					fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", mdEsc(a.Name), a.Strength, a.Quantum, mdEsc(a.Note))
				}
				b.WriteString("\n")
			}
			for _, hk := range h.HostKeys {
				mdCert(&b, hk)
			}
		}
	}
	for _, fr := range r.Files {
		fmt.Fprintf(&b, "## File `%s` (%s, %d bytes)\n\n", mdEsc(fr.Name), fr.Format, fr.Size)
		for _, e := range fr.Errors {
			fmt.Fprintf(&b, "> Error: %s\n\n", mdEsc(e))
		}
		for _, it := range fr.Items {
			mdCert(&b, it)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func mdFindings(b *strings.Builder, f []model.Finding) {
	if len(f) == 0 {
		return
	}
	b.WriteString("| Severity | Category | Finding | Detail |\n|---|---|---|---|\n")
	for _, x := range f {
		fmt.Fprintf(b, "| %s | %s | %s | %s |\n", x.Severity, x.Category, mdEsc(x.Title), mdEsc(x.Detail))
	}
	b.WriteString("\n")
}

func mdCert(b *strings.Builder, c model.CertInfo) {
	title := c.Subject
	if title == "" {
		title = c.KeyAlgorithm
	}
	fmt.Fprintf(b, "#### %s — %s\n\n", kindLabel(c.Kind), mdEsc(title))
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(b, "- **%s:** %s\n", k, mdEsc(v))
		}
	}
	row("Issuer", c.Issuer)
	row("SANs", strings.Join(c.SANs, ", "))
	if c.NotAfter != nil {
		v := c.NotAfter.Format("2006-01-02")
		if c.DaysLeft != nil {
			v += fmt.Sprintf(" (%d days left)", *c.DaysLeft)
		}
		row("Expires", v)
	}
	key := c.KeyAlgorithm
	if c.KeyBits > 0 {
		key += fmt.Sprintf(" %d bits", c.KeyBits)
	}
	if c.Curve != "" {
		key += " " + c.Curve
	}
	row("Key", strings.TrimSpace(key+" "+string(c.KeyQuantum)))
	row("Signature", strings.TrimSpace(c.SignatureAlgorithm+" "+string(c.SigQuantum)))
	row("SSH", strings.TrimSpace(c.SSHCertType+" "+c.SSHKeyID+" "+strings.Join(c.SSHPrincipals, ",")))
	row("SHA-256", c.FingerprintSHA256)
	b.WriteString("\n")
	mdFindings(b, c.Findings)
}

// PDF renders the plain-text report into a simple paginated PDF.
func PDF(r *model.ScanResult) []byte {
	var buf bytes.Buffer
	writeText(&buf, r, false)
	p := newPDF()
	for _, line := range strings.Split(buf.String(), "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trim, "══"):
			p.gap(6)
			p.rule()
			p.line(strings.TrimSpace(strings.TrimPrefix(trim, "══")), 12, true)
		case trim == "":
			p.gap(3)
		default:
			indent := len(line) - len(strings.TrimLeft(line, " "))
			bold := strings.HasSuffix(trim, ":") && !strings.Contains(trim, "  ")
			p.line(strings.Repeat("  ", indent/2)+trim, 8.5, bold)
		}
	}
	return p.bytesOut()
}
