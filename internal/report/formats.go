package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"strings"

	"github.com/rom/qcertchecker/internal/i18n"
	"github.com/rom/qcertchecker/internal/model"
)

// writeCSV emits one row per finding (plus one row per service/item with no
// findings) — the shape most useful for spreadsheets and ticketing.
func writeCSV(w io.Writer, r *model.ScanResult) error {
	cw := csv.NewWriter(w)
	cw.Write([]string{"location", "protocol", "tls_version", "grade", "pq_key_exchange", "cert_days_left", "severity", "category", "title", "detail"})
	for _, s := range r.Services {
		loc := fmt.Sprintf("%s:%d", s.Host, s.Port)
		pq := ""
		if s.Quantum != nil {
			pq = string(s.Quantum.KeyExchange)
		}
		days := ""
		if s.CertDaysLeft != nil {
			days = fmt.Sprint(*s.CertDaysLeft)
		}
		row := func(sev, cat, title, detail string) {
			cw.Write([]string{loc, s.Protocol, s.TLSVersion, s.Grade, pq, days, sev, cat, title, detail})
		}
		if s.Error != "" {
			row("info", "error", "Scan error", s.Error)
		}
		if len(s.Findings) == 0 && s.Error == "" {
			row("", "", "", "")
		}
		for _, f := range s.Findings {
			row(string(f.Severity), f.Category, f.Title, f.Detail)
		}
		if s.TLS != nil {
			for _, v := range s.TLS.Vulnerabilities {
				if v.Status == model.VulnVulnerable && !v.Active {
					row(string(v.Severity), "vulnerability", v.Name+" "+v.CVE, v.Detail)
				}
			}
		}
	}
	for _, m := range r.Mail {
		for _, f := range m.Findings {
			cw.Write([]string{"mail:" + m.Domain, "smtp", "", "", "", "", string(f.Severity), f.Category, f.Title, f.Detail})
		}
	}
	for _, fr := range r.Files {
		for _, e := range fr.Errors {
			cw.Write([]string{fr.Name, "file", "", "", "", "", "info", "error", "Parse error", e})
		}
		for i, it := range fr.Items {
			loc := fmt.Sprintf("%s#%d (%s %s)", fr.Name, i+1, kindLabel(it.Kind), it.KeyAlgorithm)
			days := ""
			if it.DaysLeft != nil {
				days = fmt.Sprint(*it.DaysLeft)
			}
			if len(it.Findings) == 0 {
				cw.Write([]string{loc, "file", "", "", string(it.KeyQuantum), days, "", "", "", ""})
			}
			for _, f := range it.Findings {
				cw.Write([]string{loc, "file", "", "", string(it.KeyQuantum), days, string(f.Severity), f.Category, f.Title, f.Detail})
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

func mdEsc(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ", "<", "&lt;", ">", "&gt;").Replace(s)
}

func writeMarkdown(w io.Writer, r *model.ScanResult, lang string) error {
	l := func(s string) string { return i18n.T(lang, s) }
	var b strings.Builder
	fmt.Fprintf(&b, l("# %s report\n\n_%s %s — %s_\n\n"), r.Tool, r.Tool, r.Version, r.Started.Format("2006-01-02 15:04 MST"))
	if len(r.Services) > 0 {
		if st := r.Stats; st != nil {
			b.WriteString(l("**Counters:** "))
			fmt.Fprintf(&b, l("%d services · PQ key exchange %d · expired certs %d · expiring certs %d"), st.Services, st.PQKeyExchange, st.Expired, st.ExpiringSoon)
			b.WriteString(l("  \n**TLS versions accepted:** "))
			var parts []string
			for _, v := range []string{"TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0", "SSLv3", "SSLv2"} {
				parts = append(parts, fmt.Sprintf("%s: %d", v, st.ByTLSVersion[v]))
			}
			b.WriteString(strings.Join(parts, " · ") + "\n\n")
		}
		b.WriteString(l("## Summary\n\n| Service | Protocol | Newest version | Grade | PQ key exchange | Cert days | Worst finding |\n|---|---|---|---|---|---|---|\n"))
		for _, s := range r.Services {
			pq, worst := "", ""
			if s.Quantum != nil {
				pq = string(s.Quantum.KeyExchange)
			}
			if len(s.Findings) > 0 {
				worst = l(string(s.Findings[0].Severity)) + ": " + i18n.Title(lang, s.Findings[0].Title)
			}
			if s.Error != "" && worst == "" {
				worst = "error: " + s.Error
			}
			days := ""
			if s.CertDaysLeft != nil {
				days = fmt.Sprint(*s.CertDaysLeft)
			}
			grade := s.Grade
			if s.GradeIfTrusted != "" {
				grade += " (" + s.GradeIfTrusted + " if trusted)"
			}
			fmt.Fprintf(&b, l("| %s:%d | %s | %s | %s | %s | %s | %s |\n"), mdEsc(s.Host), s.Port, s.Protocol, s.TLSVersion, grade, pq, days, mdEsc(worst))
		}
		b.WriteString(l("\n"))
	}
	for _, s := range r.Services {
		fmt.Fprintf(&b, l("## %s:%d (%s"), mdEsc(s.Host), s.Port, strings.ToUpper(s.Protocol))
		if s.TLSVersion != "" {
			b.WriteString(", " + s.TLSVersion)
		}
		b.WriteString(l(")"))
		if s.Grade != "" {
			fmt.Fprintf(&b, l(" — grade **%s**"), s.Grade)
		}
		b.WriteString(l("\n\n"))
		if s.Error != "" {
			fmt.Fprintf(&b, l("> Error: %s\n\n"), mdEsc(s.Error))
		}
		if s.Quantum != nil {
			fmt.Fprintf(&b, l("**Quantum readiness:** key exchange `%s`, authentication `%s`. %s\n\n"), s.Quantum.KeyExchange, s.Quantum.Authentication, s.Quantum.Verdict)
		}
		mdFindings(&b, s.Findings, lang)
		if t := s.TLS; t != nil {
			var sup []string
			for _, p := range t.Protocols {
				if p.Supported {
					sup = append(sup, p.Name)
				}
			}
			fmt.Fprintf(&b, l("**Protocols:** %s\n\n"), strings.Join(sup, ", "))
			if len(t.CipherSuites) > 0 {
				b.WriteString(l("| Protocol | Cipher suite | Strength | Key exchange | Note |\n|---|---|---|---|---|\n"))
				for _, cs := range t.CipherSuites {
					fmt.Fprintf(&b, l("| %s | `%s` | %s | %s | %s |\n"), cs.Protocol, cs.Name, cs.Strength, mdEsc(cs.KexDetail), mdEsc(cs.Note))
				}
				b.WriteString(l("\n"))
			}
			if len(t.Vulnerabilities) > 0 {
				b.WriteString(l("| Vulnerability | CVE | Status | Method | Detail |\n|---|---|---|---|---|\n"))
				for _, v := range t.Vulnerabilities {
					m := "derived"
					if v.Active {
						m = "probed"
					}
					fmt.Fprintf(&b, l("| %s | %s | %s | %s | %s |\n"), mdEsc(v.Name), v.CVE, v.Status, m, mdEsc(v.Detail))
				}
				b.WriteString(l("\n"))
			}
			if len(t.Simulations) > 0 {
				b.WriteString(l("| Client | Protocol | Cipher suite | Key exchange |\n|---|---|---|---|\n"))
				for _, x := range t.Simulations {
					if x.Error != "" {
						fmt.Fprintf(&b, l("| %s | ✗ | %s | |\n"), x.Client, mdEsc(x.Error))
						continue
					}
					fmt.Fprintf(&b, l("| %s | %s | `%s` | %s %s |\n"), x.Client, x.Protocol, x.Cipher, x.Group, x.Quantum)
				}
				b.WriteString(l("\n"))
			}
			if len(t.Groups) > 0 {
				b.WriteString(l("| Group | Quantum | Strength |\n|---|---|---|\n"))
				for _, g := range t.Groups {
					fmt.Fprintf(&b, l("| %s | %s | %s |\n"), g.Name, g.Quantum, g.Strength)
				}
				b.WriteString(l("\n"))
			}
			for ci, ch := range t.Chains {
				fmt.Fprintf(&b, l("### Certificate chain %d\n\n"), ci+1)
				for _, c := range ch {
					mdCert(&b, c, lang)
				}
			}
		}
		if r := s.RDP; r != nil {
			fmt.Fprintf(&b, l("**RDP:** NLA required %v · standard RDP security %v\n\n| Security layer | Supported | Detail |\n|---|---|---|\n"), r.NLARequired, r.StandardSecurity)
			for _, p := range r.Protocols {
				fmt.Fprintf(&b, l("| %s | %v | %s |\n"), p.Name, p.Supported, mdEsc(p.Detail))
			}
			b.WriteString(l("\n"))
		}
		if k := s.IKE; k != nil {
			fmt.Fprintf(&b, l("**IKE (UDP %d):** IKEv2 %v · IKEv1 main %v · aggressive %v · aggressive+PSK %v · preferred group %s\n\n"), k.Port, k.IKEv2, k.IKEv1MainMode, k.IKEv1Aggressive, k.IKEv1AggressivePSK, k.PreferredGroup)
			b.WriteString(l("| Type | Transform | Supported | Strength | Quantum |\n|---|---|---|---|---|\n"))
			for _, x := range k.Transforms {
				fmt.Fprintf(&b, l("| %s | %s | %v | %s | %s |\n"), x.Type, mdEsc(x.Name), x.Supported, x.Strength, x.Quantum)
			}
			b.WriteString(l("\n"))
		}
		if d := s.DNS; d != nil {
			if d.Zone == "" {
				fmt.Fprintf(&b, l("**DNS server:** UDP %v · TCP %v · EDNS %v · recursive %v · open resolver %v · version %s\n\n"), d.UDP, d.TCP, d.EDNS, d.Recursive, d.OpenResolver, mdEsc(d.Version))
			} else {
				fmt.Fprintf(&b, l("**DNSSEC %s:** signed %v · secure chain %v · denial %s\n\n| Record | Tag | Detail |\n|---|---|---|\n"), d.Zone, d.Signed, d.Secure, d.Denial)
				for _, k := range d.Keys {
					fmt.Fprintf(&b, l("| DNSKEY %s | %d | %s %d bits (%s) |\n"), k.Role, k.Tag, k.AlgName, k.Bits, k.Strength)
				}
				for _, x := range d.DS {
					fmt.Fprintf(&b, l("| DS | %d | %s, matches %v |\n"), x.Tag, x.DigestName, x.Matches)
				}
				for _, sg := range d.Signatures {
					fmt.Fprintf(&b, l("| RRSIG %s | %d | expires %s (%d days) |\n"), sg.Covers, sg.Tag, sg.Expiration.Format("2006-01-02"), sg.DaysLeft)
				}
				for _, ns := range d.Nameservers {
					fmt.Fprintf(&b, l("| NS %s | | %s UDP %v TCP %v serial %d |\n"), ns.Name, ns.IP, ns.UDP, ns.TCP, ns.Serial)
				}
				b.WriteString(l("\n"))
			}
		}
		if m := s.SMB; m != nil {
			fmt.Fprintf(&b, l("**SMB:** max %s · SMB1 %v · signing required %v · encryption %v %s · NTLM host %s / %s · OS %s\n\n"),
				m.MaxDialect, m.SMB1, m.SigningRequired, m.EncryptionCap, strings.Join(m.Ciphers, ","), m.NetBIOSComputer, m.DNSDomain, m.OSVersion)
		}
		if m := s.SNMP; m != nil {
			fmt.Fprintf(&b, l("**SNMP:** v3 %v · engine %s (%s %s %s) · v1 communities %s · v2c communities %s · sysDescr %s\n\n"),
				m.V3, m.EngineID, m.EngineEnterprise, m.EngineFormat, m.EngineData, strings.Join(m.V1Communities, ","), strings.Join(m.V2cCommunities, ","), m.SysDescr)
		}
		if o := s.OpenVPN; o != nil {
			fmt.Fprintf(&b, l("**OpenVPN:** transport %s · answers unauthenticated reset %v · TLS analysed %v\n\n"), strings.ToUpper(o.Transport), o.Responded, o.TLSScanned)
		}
		if w := s.WireGuard; w != nil {
			fmt.Fprintf(&b, l("**WireGuard:** state %s · authenticated probe %v · preshared key %v\n\n"), l(w.State), w.Authenticated, w.PSK)
		}
		if q := s.QUIC; q != nil {
			fmt.Fprintf(&b, l("**QUIC:** handshake %v · ALPN %s · Retry %v · versions %s\n\n"), q.Handshake, q.ALPN, q.Retry, strings.Join(q.Versions, ", "))
		}
		if n := s.NTS; n != nil {
			fmt.Fprintf(&b, l("**NTS-KE:** AEAD %s · accepted %s · cookies %d · NTP server %s port %d\n\n"), n.AEAD, strings.Join(n.AEADSupported, ", "), n.Cookies, n.NTPServer, n.NTPPort)
		}
		if p := s.IPMI; p != nil {
			fmt.Fprintf(&b, l("**IPMI:** 1.5 %v · 2.0 %v · auth types %s · anonymous login %v · null users %v · vendor %s\n\n"), p.IPMI15, p.IPMI20, strings.Join(p.AuthTypes, ", "), p.AnonymousLogin, p.NullUsers, p.Vendor)
		}
		if v := s.VNC; v != nil {
			var types []string
			for _, st := range v.Security {
				types = append(types, st.Name+" ("+l(st.Rating)+")")
			}
			fmt.Fprintf(&b, l("**VNC:** RFB %s · security types %s\n\n"), v.Version, strings.Join(types, ", "))
		}
		if d := s.LDAP; d != nil {
			fmt.Fprintf(&b, l("**LDAP:** %s · versions %s · StartTLS %v · SASL %s · anonymous bind %s · domain level %s\n\n"), d.Vendor, strings.Join(d.Versions, ", "), d.StartTLS, strings.Join(d.SASLMechanisms, ", "), d.AnonymousBind, d.DomainLevel)
		}
		if m := s.MSSQL; m != nil {
			fmt.Fprintf(&b, l("**SQL Server:** %s %s · encryption %s · TDS 8.0 %v · strict only %v\n\n"), m.Product, m.Version, l(m.Encryption), m.TDS8, m.StrictOnly)
		}
		if rs := s.RadSec; rs != nil {
			fmt.Fprintf(&b, l("**RadSec:** client certificate required %v · RADIUS/1.1 %v · accepted CAs %s\n\n"), rs.ClientCertRequested, rs.RADIUS11, strings.Join(rs.AcceptableCAs, "; "))
		}
		if m := s.MongoDB; m != nil {
			fmt.Fprintf(&b, l("**MongoDB:** version %s · TLS %v · unencrypted %v · client cert requested %v · auth required %s\n\n"), m.Version, m.TLS, m.Plaintext, m.ClientCertRequested, l(boolp(m.AuthRequired)))
		}
		if rd := s.Redis; rd != nil {
			fmt.Fprintf(&b, l("**Redis:** %s %s · TLS %v · unencrypted %v · client cert requested %v · auth required %s\n\n"), rd.Server, rd.Version, rd.TLS, rd.Plaintext, rd.ClientCertRequested, l(boolp(rd.AuthRequired)))
		}
		if c := s.CAA; c != nil && c.Found {
			var recs []string
			for _, r := range c.Records {
				recs = append(recs, r.Tag+" "+r.Value)
			}
			fmt.Fprintf(&b, l("**CAA** (at %s, DNSSEC %v): %s\n\n"), c.FoundAt, c.DNSSEC, strings.Join(recs, "; "))
		}
		if d := s.DANE; d != nil && len(d.Records) > 0 {
			fmt.Fprintf(&b, l("**TLSA** %s (DNSSEC %v, matches %v)\n\n"), d.Name, d.DNSSEC, d.Matched)
		}
		if k := s.KRB; k != nil {
			fmt.Fprintf(&b, l("**Kerberos:** realm %s · principal %s (%s) · clock skew %s\n\n| Etype | Supported | Strength |\n|---|---|---|\n"), k.Realm, k.Principal, k.PrincipalStatus, k.ClockSkew)
			for _, e := range k.Etypes {
				fmt.Fprintf(&b, "| %s | %v | %s |\n", e.Name, e.Supported, l(e.Strength))
			}
			b.WriteString("\n")
		}
		if t := s.TLS; t != nil {
			for _, mi := range t.MissingIntermediates {
				b.WriteString(l("**Missing intermediate (fetched via AIA):**\n\n"))
				mdCert(&b, mi, lang)
			}
		}
		if h := s.SSH; h != nil {
			fmt.Fprintf(&b, l("**Banner:** `%s` · strict KEX: %v\n\n"), mdEsc(h.Banner), h.StrictKex)
			for _, sec := range []struct {
				n string
				a []model.SSHAlgorithm
			}{{"Key exchange", h.KexAlgorithms}, {"Host key", h.HostKeyAlgs}, {"Cipher", h.Ciphers}, {"MAC", h.MACs}} {
				fmt.Fprintf(&b, l("| %s | Strength | Quantum | Note |\n|---|---|---|---|\n"), sec.n)
				for _, a := range sec.a {
					fmt.Fprintf(&b, l("| `%s` | %s | %s | %s |\n"), mdEsc(a.Name), a.Strength, a.Quantum, mdEsc(a.Note))
				}
				b.WriteString(l("\n"))
			}
			for _, hk := range h.HostKeys {
				mdCert(&b, hk, lang)
			}
		}
	}
	for _, m := range r.Mail {
		fmt.Fprintf(&b, l("## Mail domain %s\n\n- **MX:** %s\n- **MTA-STS:** %s %s\n- **TLS-RPT:** %s\n\n"), mdEsc(m.Domain), strings.Join(m.MX, ", "), m.MTASTSMode, strings.Join(m.MTASTSMX, " "), mdEsc(m.TLSRPT))
		mdFindings(&b, m.Findings, lang)
	}
	for _, fr := range r.Files {
		fmt.Fprintf(&b, l("## File `%s` (%s, %d bytes)\n\n"), mdEsc(fr.Name), fr.Format, fr.Size)
		for _, e := range fr.Errors {
			fmt.Fprintf(&b, l("> Error: %s\n\n"), mdEsc(e))
		}
		for _, it := range fr.Items {
			mdCert(&b, it, lang)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func mdFindings(b *strings.Builder, f []model.Finding, lang string) {
	l := func(s string) string { return i18n.T(lang, s) }
	if len(f) == 0 {
		return
	}
	b.WriteString(l("| Severity | Category | Finding | Detail |\n|---|---|---|---|\n"))
	for _, x := range f {
		fmt.Fprintf(b, l("| %s | %s | %s | %s |\n"), x.Severity, x.Category, mdEsc(i18n.Title(lang, x.Title)), mdEsc(x.Detail))
	}
	b.WriteString(l("\n"))
}

func mdCert(b *strings.Builder, c model.CertInfo, lang string) {
	l := func(s string) string { return i18n.T(lang, s) }
	title := c.Subject
	if title == "" {
		title = c.KeyAlgorithm
	}
	fmt.Fprintf(b, l("#### %s — %s\n\n"), l(kindLabel(c.Kind)), mdEsc(title))
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(b, l("- **%s:** %s\n"), k, mdEsc(v))
		}
	}
	row(l("Issuer"), c.Issuer)
	row(l("SANs"), strings.Join(c.SANs, ", "))
	if c.NotAfter != nil {
		v := c.NotAfter.Format("2006-01-02")
		if c.DaysLeft != nil {
			v += fmt.Sprintf(" (%d days left)", *c.DaysLeft)
		}
		row(l("Expires"), v)
	}
	key := c.KeyAlgorithm
	if c.KeyBits > 0 {
		key += fmt.Sprintf(" %d bits", c.KeyBits)
	}
	if c.Curve != "" {
		key += " " + c.Curve
	}
	row(l("Key"), strings.TrimSpace(key+" "+string(c.KeyQuantum)))
	row(l("Signature"), strings.TrimSpace(c.SignatureAlgorithm+" "+string(c.SigQuantum)))
	row(l("SSH"), strings.TrimSpace(c.SSHCertType+" "+c.SSHKeyID+" "+strings.Join(c.SSHPrincipals, ",")))
	row(l("SHA-256"), c.FingerprintSHA256)
	b.WriteString(l("\n"))
	mdFindings(b, c.Findings, lang)
}

// PDF renders the plain-text report into a simple paginated PDF.
func PDF(r *model.ScanResult) []byte { return PDFLang(r, "en") }

// PDFLang renders the text report in lang as a PDF.
func PDFLang(r *model.ScanResult, lang string) []byte {
	var buf bytes.Buffer
	writeText(&buf, r, false, lang)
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
