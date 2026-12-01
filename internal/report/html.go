package report

import (
	"fmt"
	"html/template"
	"io"
	"strings"

	"github.com/rom/qcertchecker/internal/i18n"
	"github.com/rom/qcertchecker/internal/model"
)

var funcs = template.FuncMap{
	"upper": strings.ToUpper,
	"join":  strings.Join,
	"kind":  kindLabel,
	"yn":    yn,
	"ynv":   func(b bool) string { return yn(&b) },
	"q":     func(q model.Quantum) string { return string(q) },
	"sev":   func(s model.Severity) string { return string(s) },
	"date":  func(t interface{ Format(string) string }) string { return t.Format("2006-01-02") },
	"gradeClass": func(g string) string {
		switch {
		case strings.HasPrefix(g, "A"):
			return "g-a"
		case g == "B":
			return "g-b"
		case g == "":
			return "g-none"
		}
		return "g-f"
	},
	"keydesc": func(c model.CertInfo) string {
		s := c.KeyAlgorithm
		if c.KeyBits > 0 {
			s += fmt.Sprintf(" %d bits", c.KeyBits)
		}
		if c.Curve != "" {
			s += " (" + c.Curve + ")"
		}
		if c.SecurityBits > 0 {
			s += fmt.Sprintf(", ~%d-bit security", c.SecurityBits)
		}
		return s
	},
	"deref": func(p *int) int {
		if p == nil {
			return 0
		}
		return *p
	},
	"supported":  func(p []model.ProtocolSupport) []model.ProtocolSupport { return p },
	"legacy":     func(v uint16) bool { return v < 0x0303 },
	"inc":        func(i int) int { return i + 1 },
	"t":          func(s any) string { return fmt.Sprint(s) },
	"title":      func(s string) string { return s },
	"lang":       func() string { return "en" },
	"versions":   func() []string { return []string{"TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0", "SSLv3", "SSLv2"} },
	"legacyName": func(v string) bool { return v != "TLS 1.3" && v != "TLS 1.2" },
	"versionClass": func(v string) string {
		switch v {
		case "TLS 1.3", "TLS 1.2":
			return "v-good"
		case "TLS 1.1", "TLS 1.0":
			return "v-old"
		}
		return "v-bad"
	},
	"vulnClass": func(s string) string { return strings.ReplaceAll(s, " ", "-") },
	"pair":      func(t string, a []model.SSHAlgorithm) algSection { return algSection{t, a} },
}

var htmlTmpl = template.Must(template.New("r").Funcs(funcs).Parse(`<!doctype html>
<html lang="{{lang}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Tool}} {{t "report"}}</title>
<style>
:root{--bg:#f6f7f9;--panel:#fff;--text:#1a2029;--dim:#5a6673;--border:#d9dee6;--red:#d6334a;--orange:#e07b16;--yellow:#b58900;--green:#1f9d55;--blue:#3b6fd8}
@media (prefers-color-scheme:dark){:root{--bg:#0f1419;--panel:#171d26;--text:#e6edf3;--dim:#9aa7b4;--border:#2a3542;--red:#ff5c6c;--orange:#ff9f45;--yellow:#ffd166;--green:#4ade80;--blue:#7aa2ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:16px}h1{font-size:1.4rem;margin:.2em 0}h2{font-size:1.15rem;margin:0}h3{font-size:1rem;margin:1em 0 .4em}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px 16px;margin:14px 0}
.head{display:flex;gap:12px;align-items:center;flex-wrap:wrap}.grade{font-weight:800;font-size:1.3rem;border-radius:8px;padding:2px 12px;color:#fff}
.g-a{background:var(--green)}.g-b{background:var(--orange)}.g-f{background:var(--red)}.g-none{background:var(--dim)}
.dim{color:var(--dim)}.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.85em;word-break:break-all}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:.4em 0}th,td{text-align:left;padding:4px 8px;border-bottom:1px solid var(--border);vertical-align:top}th{font-size:.8rem;color:var(--dim);font-weight:600}
.pill{display:inline-block;border-radius:999px;padding:0 9px;font-size:.78rem;font-weight:600;border:1px solid currentColor;white-space:nowrap}
.critical,.insecure{color:var(--red)}.high{color:var(--red)}.medium,.weak{color:var(--orange)}.low{color:var(--yellow)}.info,.acceptable{color:var(--dim)}.ok,.strong{color:var(--green)}
.post-quantum,.pq-hybrid{color:var(--green)}.quantum-vulnerable{color:var(--orange)}
.on{color:var(--green)}.on.legacy{color:var(--red)}.off{color:var(--dim);text-decoration:line-through}
.cert{border-left:3px solid var(--border);padding:4px 0 4px 12px;margin:10px 0}.kv{display:grid;grid-template-columns:max-content 1fr;gap:2px 12px}.kv dt{color:var(--dim)}.kv dd{margin:0}
.qbox{border:1px solid var(--border);border-radius:8px;padding:8px 12px;margin:10px 0}
.tiles{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0}.tile{border:1px solid var(--border);border-radius:8px;padding:6px 10px;min-width:90px}.tile b{display:block;font-size:1.2rem}.tile span{font-size:.75rem;color:var(--dim)}.tile.bad b{color:var(--red)}
table.sortable th{cursor:pointer;user-select:none}table.sortable th[aria-sort=ascending]::after{content:" ▲"}table.sortable th[aria-sort=descending]::after{content:" ▼"}
.v-good{color:var(--green)}.v-old{color:var(--orange)}.v-bad{color:var(--red)}.vulnerable{color:var(--red)}.not-vulnerable{color:var(--green)}.inconclusive{color:var(--yellow)}.not-tested{color:var(--dim)}
</style></head><body><main>
<h1>🔐 {{.Tool}} {{t "report"}}</h1>
<p class="dim">{{.Tool}} {{.Version}} · {{.Started.Format "2006-01-02 15:04:05 MST"}}{{if .Targets}} · {{t "targets"}}: {{join .Targets ", "}}{{end}}</p>
{{if .Services}}<div class="card scroll"><h2>{{t "Summary"}}</h2>
{{with .Stats}}<div class="tiles"><div class="tile"><b>{{.Services}}</b><span>{{t "services"}}</span></div>
{{range $v := versions}}<div class="tile {{if and (gt (index $.Stats.ByTLSVersion $v) 0) (legacyName $v)}}bad{{end}}"><b>{{index $.Stats.ByTLSVersion $v}}</b><span>{{$v}}</span></div>{{end}}
<div class="tile"><b>{{.PQKeyExchange}}</b><span>{{t "PQ key exchange"}}</span></div><div class="tile {{if .Expired}}bad{{end}}"><b>{{.Expired}}</b><span>{{t "expired certs"}}</span></div><div class="tile"><b>{{.ExpiringSoon}}</b><span>{{t "expiring certs"}}</span></div>
{{range $g, $n := .ByGrade}}<div class="tile"><b>{{$n}}</b><span>{{t "grade"}} {{$g}}</span></div>{{end}}</div>{{end}}
<p class="dim">{{t "Click a column header to sort."}}</p>
<table class="sortable"><tr><th>{{t "Service"}}</th><th>{{t "Protocol"}}</th><th>{{t "Newest version"}}</th><th>{{t "Grade"}}</th><th>{{t "PQ key exchange"}}</th><th>{{t "Cert days left"}}</th><th>{{t "Top finding"}}</th></tr>
{{range .Services}}<tr><td class="mono">{{.Host}}:{{.Port}}{{if .Service}} <span class="dim">{{.Service}}</span>{{end}}</td><td>{{t .Protocol}}</td><td>{{.TLSVersion}}</td><td><span class="grade {{gradeClass .Grade}}">{{if .Grade}}{{.Grade}}{{else}}–{{end}}</span>{{if .GradeIfTrusted}} <span class="dim">({{.GradeIfTrusted}} {{t "if trusted"}})</span>{{end}}</td>
<td>{{with .Quantum}}<span class="pill {{q .KeyExchange}}">{{t (q .KeyExchange)}}</span>{{end}}</td><td data-sort="{{if .CertDaysLeft}}{{deref .CertDaysLeft}}{{else}}99999{{end}}">{{if .CertDaysLeft}}{{deref .CertDaysLeft}}{{end}}</td>
<td data-sort="{{if .Findings}}{{with index .Findings 0}}{{sev .Severity}}{{end}}{{end}}">{{if .Findings}}{{with index .Findings 0}}<span class="pill {{sev .Severity}}">{{t (sev .Severity)}}</span> {{title .Title}}{{end}}{{else if .Error}}<span class="dim">{{.Error}}</span>{{end}}</td></tr>{{end}}
</table></div>{{end}}
{{range .Services}}<section class="card">
<div class="head"><span class="grade {{gradeClass .Grade}}">{{if .Grade}}{{.Grade}}{{else}}–{{end}}</span>{{if .GradeIfTrusted}}<span class="dim">{{.GradeIfTrusted}} {{t "if trusted"}}</span>{{end}}<h2 class="mono">{{.Host}}:{{.Port}}</h2>{{if .Service}}<span class="dim">{{.Service}}</span>{{end}}<span class="pill">{{upper .Protocol}}</span>{{if .TLSVersion}}<span class="pill {{versionClass .TLSVersion}}">{{.TLSVersion}}</span>{{end}}{{if .CertDaysLeft}}<span class="pill {{if lt (deref .CertDaysLeft) 0}}critical{{end}}">{{t "cert"}} {{deref .CertDaysLeft}} {{t "days"}}</span>{{end}}{{if .IP}}<span class="dim">{{.IP}}</span>{{end}}<span class="dim">{{.Duration}}</span></div>
{{if .Error}}<p class="critical">{{t "Error"}}: {{.Error}}</p>{{end}}
{{if .GradeCaps}}<p class="dim">{{t "Grade limited by:"}} {{range $i, $c := .GradeCaps}}{{if $i}}; {{end}}{{title $c}}{{end}}</p>{{end}}
{{with .Quantum}}<div class="qbox"><b>{{t "Quantum readiness"}}</b> — key exchange <span class="pill {{q .KeyExchange}}">{{t (q .KeyExchange)}}</span> {{t "authentication"}} <span class="pill {{q .Authentication}}">{{t (q .Authentication)}}</span><br>{{t .Verdict}}{{if .PQAlgorithms}} <span class="dim">({{join .PQAlgorithms ", "}})</span>{{end}}</div>{{end}}
{{template "findings" .Findings}}
{{with .RDP}}<h3>{{t "RDP security negotiation"}}</h3><p>NLA required: <b>{{t (ynv .NLARequired)}}</b> · standard RDP security: <b class="{{if .StandardSecurity}}critical{{end}}">{{t (ynv .StandardSecurity)}}</b></p>
<div class="scroll"><table class="sortable"><tr><th>{{t "Security layer"}}</th><th>{{t "Supported"}}</th><th>{{t "Detail"}}</th></tr>{{range .Protocols}}<tr><td>{{.Name}}</td><td>{{t (ynv .Supported)}}</td><td class="dim">{{.Detail}}</td></tr>{{end}}</table></div>{{end}}
{{with .IKE}}<h3>IKE / IPsec (UDP {{.Port}}{{if .NATT}}, NAT-T{{end}})</h3><dl class="kv"><dt>{{t "IKEv2"}}</dt><dd>{{t (ynv .IKEv2)}}</dd><dt>{{t "IKEv1 main mode"}}</dt><dd>{{t (ynv .IKEv1MainMode)}}</dd><dt>{{t "IKEv1 aggressive"}}</dt><dd class="{{if .IKEv1Aggressive}}high{{end}}">{{t (ynv .IKEv1Aggressive)}}{{if .IKEv1AggressivePSK}} (pre-shared key — crackable){{end}}</dd><dt>{{t "Preferred group"}}</dt><dd>{{.PreferredGroup}}</dd><dt>{{t "Cookie / fragmentation / intermediate"}}</dt><dd>{{t (ynv .CookieRequired)}} / {{t (ynv .Fragmentation)}} / {{t (ynv .Intermediate)}}</dd><dt>{{t "CERTREQ CAs"}}</dt><dd>{{.CertRequests}}</dd>{{if .VendorIDs}}<dt>{{t "Vendor IDs"}}</dt><dd>{{join .VendorIDs ", "}}</dd>{{end}}</dl>
<div class="scroll"><table class="sortable"><tr><th>{{t "Type"}}</th><th>{{t "Transform"}}</th><th>{{t "Supported"}}</th><th>{{t "Strength"}}</th><th>{{t "Quantum"}}</th><th>{{t "Note"}}</th></tr>{{range .Transforms}}<tr><td>{{.Type}}</td><td class="mono">{{.Name}}</td><td>{{t (ynv .Supported)}}</td><td><span class="pill {{.Strength}}">{{t .Strength}}</span></td><td>{{if .Quantum}}<span class="pill {{q .Quantum}}">{{t (q .Quantum)}}</span>{{end}}</td><td class="dim">{{.Note}}</td></tr>{{end}}</table></div>{{end}}
{{with .DNS}}{{if .Zone}}<h3>DNSSEC: {{.Zone}}</h3><dl class="kv"><dt>{{t "Resolver"}}</dt><dd>{{.Resolver}}</dd><dt>{{t "Signed"}}</dt><dd>{{t (ynv .Signed)}}</dd><dt>{{t "Secure chain"}}</dt><dd class="{{if and .Signed (not .Secure)}}critical{{end}}">{{t (ynv .Secure)}}</dd>{{if .Denial}}<dt>{{t "Denial of existence"}}</dt><dd>{{.Denial}}{{if eq .Denial "NSEC3"}} (iterations {{.NSEC3Iter}}, salt "{{.NSEC3Salt}}", opt-out {{t (ynv .NSEC3OptOut)}}){{end}}</dd>{{end}}</dl>
{{if .Keys}}<div class="scroll"><table class="sortable"><tr><th>{{t "DNSKEY tag"}}</th><th>{{t "Role"}}</th><th>{{t "Algorithm"}}</th><th>{{t "Bits"}}</th><th>{{t "Strength"}}</th></tr>{{range .Keys}}<tr><td>{{.Tag}}</td><td>{{.Role}}</td><td>{{.AlgName}}</td><td>{{.Bits}}</td><td><span class="pill {{.Strength}}">{{t .Strength}}</span></td></tr>{{end}}</table></div>{{end}}
{{if .DS}}<div class="scroll"><table class="sortable"><tr><th>{{t "DS tag"}}</th><th>{{t "Algorithm"}}</th><th>{{t "Digest"}}</th><th>{{t "Matches DNSKEY"}}</th></tr>{{range .DS}}<tr><td>{{.Tag}}</td><td>{{.Algorithm}}</td><td>{{.DigestName}}</td><td class="{{if not .Matches}}critical{{end}}">{{t (ynv .Matches)}}</td></tr>{{end}}</table></div>{{end}}
{{if .Signatures}}<div class="scroll"><table class="sortable"><tr><th>{{t "RRSIG covers"}}</th><th>{{t "Key tag"}}</th><th>{{t "Expires"}}</th><th>{{t "Days left"}}</th><th>{{t "Valid"}}</th></tr>{{range .Signatures}}<tr><td>{{.Covers}}</td><td>{{.Tag}}</td><td>{{.Expiration.Format "2006-01-02 15:04"}}</td><td>{{.DaysLeft}}</td><td>{{if .Valid}}{{t (yn .Valid)}}{{else}}—{{end}} <span class="dim">{{.Error}}</span></td></tr>{{end}}</table></div>{{end}}
{{if .Nameservers}}<div class="scroll"><table class="sortable"><tr><th>{{t "Nameserver"}}</th><th>{{t "IP"}}</th><th>{{t "UDP"}}</th><th>{{t "TCP"}}</th><th>{{t "SOA serial"}}</th><th>{{t "Recursion"}}</th><th>{{t "Error"}}</th></tr>{{range .Nameservers}}<tr><td class="mono">{{.Name}}</td><td>{{.IP}}</td><td>{{t (ynv .UDP)}}</td><td>{{t (ynv .TCP)}}</td><td>{{.Serial}}</td><td>{{t (ynv .Recursion)}}</td><td class="dim">{{.Error}}</td></tr>{{end}}</table></div>{{end}}
{{else}}<h3>{{t "DNS server"}}</h3><dl class="kv"><dt>{{t "UDP / TCP / EDNS"}}</dt><dd>{{t (ynv .UDP)}} / {{t (ynv .TCP)}} / {{t (ynv .EDNS)}}</dd><dt>{{t "Recursive"}}</dt><dd>{{t (ynv .Recursive)}}</dd><dt>{{t "Open resolver"}}</dt><dd class="{{if .OpenResolver}}critical{{end}}">{{t (ynv .OpenResolver)}}</dd><dt>{{t "Validates DNSSEC"}}</dt><dd>{{t (yn .Validates)}}</dd>{{if .Version}}<dt>{{t "Version"}}</dt><dd>{{.Version}}</dd>{{end}}</dl>{{end}}{{end}}
{{with .SMB}}<h3>SMB</h3><dl class="kv"><dt>{{t "Max dialect"}}</dt><dd>{{.MaxDialect}}</dd><dt>{{t "Signing enabled / required"}}</dt><dd>{{t (ynv .SigningEnabled)}} / <span class="{{if not .SigningRequired}}medium{{end}}">{{t (ynv .SigningRequired)}}</span></dd><dt>{{t "Encryption"}}</dt><dd>{{t (ynv .EncryptionCap)}} {{join .Ciphers ", "}}</dd>{{if .SigningAlgorithms}}<dt>{{t "Signing algorithms"}}</dt><dd>{{join .SigningAlgorithms ", "}}</dd>{{end}}{{if .AuthMechanisms}}<dt>{{t "Auth mechanisms"}}</dt><dd>{{join .AuthMechanisms ", "}}</dd>{{end}}{{if .NetBIOSComputer}}<dt>{{t "NetBIOS computer / domain"}}</dt><dd>{{.NetBIOSComputer}} / {{.NetBIOSDomain}}</dd>{{end}}{{if .DNSDomain}}<dt>{{t "DNS domain"}}</dt><dd>{{.DNSDomain}}</dd>{{end}}{{if .OSVersion}}<dt>{{t "OS version"}}</dt><dd>{{.OSVersion}}</dd>{{end}}</dl>
<div class="scroll"><table class="sortable"><tr><th>{{t "Dialect"}}</th><th>{{t "Supported"}}</th></tr>{{range .Dialects}}<tr><td>{{.Name}}</td><td class="{{if and .Supported (eq .Code 0)}}critical{{end}}">{{t (ynv .Supported)}}</td></tr>{{end}}</table></div>{{end}}
{{with .SNMP}}<h3>SNMP</h3><dl class="kv"><dt>SNMPv3</dt><dd>{{t (ynv .V3)}}</dd>{{if .EngineID}}<dt>{{t "Engine ID"}}</dt><dd class="mono">{{.EngineID}}</dd><dt>{{t "Engine vendor / format"}}</dt><dd>{{.EngineEnterprise}} · {{.EngineFormat}} {{.EngineData}}</dd><dt>{{t "Engine boots / uptime"}}</dt><dd>{{.EngineBoots}} / {{.EngineUptime}}</dd>{{end}}<dt>{{t "SNMPv1 communities"}}</dt><dd class="{{if .V1Communities}}high{{end}}">{{join .V1Communities ", "}}</dd><dt>{{t "SNMPv2c communities"}}</dt><dd class="{{if .V2cCommunities}}high{{end}}">{{join .V2cCommunities ", "}}</dd>{{if .SysDescr}}<dt>sysDescr</dt><dd>{{.SysDescr}}</dd>{{end}}</dl>{{end}}
{{with .OpenVPN}}<h3>OpenVPN</h3><dl class="kv"><dt>{{t "Transport"}}</dt><dd>{{.Transport}}</dd><dt>{{t "Answers unauthenticated reset"}}</dt><dd class="{{if .Responded}}medium{{end}}">{{t (ynv .Responded)}}</dd><dt>{{t "TLS analysed"}}</dt><dd>{{t (ynv .TLSScanned)}}</dd>{{if .Error}}<dt>{{t "Error"}}</dt><dd>{{.Error}}</dd>{{end}}</dl>{{end}}
{{with .WireGuard}}<h3>WireGuard</h3><dl class="kv"><dt>{{t "State"}}</dt><dd>{{t .State}}</dd><dt>{{t "Authenticated probe"}}</dt><dd>{{t (ynv .Authenticated)}}</dd><dt>{{t "Preshared key"}}</dt><dd>{{t (ynv .PSK)}}</dd>{{if .PeerKey}}<dt>{{t "Server public key"}}</dt><dd class="mono">{{.PeerKey}}</dd>{{end}}{{if .Error}}<dt>{{t "Error"}}</dt><dd>{{.Error}}</dd>{{end}}</dl>{{end}}
{{with .QUIC}}<h3>QUIC</h3><dl class="kv"><dt>{{t "Handshake"}}</dt><dd>{{t (ynv .Handshake)}}</dd>{{if .ALPN}}<dt>ALPN</dt><dd>{{.ALPN}}</dd>{{end}}<dt>Retry</dt><dd>{{t (ynv .Retry)}}</dd>{{if .Versions}}<dt>{{t "Versions"}}</dt><dd>{{join .Versions ", "}}</dd>{{end}}{{range $k, $v := .TransportParams}}<dt class="mono">{{$k}}</dt><dd>{{$v}}</dd>{{end}}{{if .Error}}<dt>{{t "Error"}}</dt><dd>{{.Error}}</dd>{{end}}</dl>{{end}}
{{with .NTS}}<h3>NTS-KE</h3><dl class="kv"><dt>{{t "Next protocol"}}</dt><dd>{{join .NextProtocols ", "}}</dd><dt>AEAD</dt><dd>{{.AEAD}}</dd>{{if .AEADSupported}}<dt>{{t "AEAD algorithms accepted"}}</dt><dd>{{join .AEADSupported ", "}}</dd>{{end}}<dt>{{t "Cookies"}}</dt><dd>{{.Cookies}} × {{.CookieSize}} B</dd>{{if .NTPServer}}<dt>{{t "NTP server"}}</dt><dd>{{.NTPServer}}</dd>{{end}}{{if .NTPPort}}<dt>{{t "NTP port"}}</dt><dd>{{.NTPPort}}</dd>{{end}}{{if .Error}}<dt>{{t "Error"}}</dt><dd>{{.Error}}</dd>{{end}}</dl>{{end}}
{{with .IPMI}}<h3>IPMI</h3><dl class="kv"><dt>IPMI 1.5 / 2.0</dt><dd>{{t (ynv .IPMI15)}} / <span class="{{if .IPMI20}}high{{end}}">{{t (ynv .IPMI20)}}</span></dd><dt>{{t "Auth types"}}</dt><dd>{{join .AuthTypes ", "}}</dd><dt>{{t "Anonymous login"}}</dt><dd class="{{if .AnonymousLogin}}high{{end}}">{{t (ynv .AnonymousLogin)}}</dd><dt>{{t "Null user names"}}</dt><dd class="{{if .NullUsers}}high{{end}}">{{t (ynv .NullUsers)}}</dd><dt>{{t "Per-message auth disabled"}}</dt><dd>{{t (ynv .PerMessageAuthDisabled)}}</dd><dt>{{t "KG key set"}}</dt><dd>{{t (ynv .KGSet)}}</dd>{{if .Vendor}}<dt>{{t "Vendor"}}</dt><dd>{{.Vendor}}</dd>{{end}}</dl>{{end}}
{{with .VNC}}<h3>VNC</h3><p>RFB {{.Version}}{{if .Error}} · {{.Error}}{{end}}</p><div class="scroll"><table class="sortable"><tr><th>{{t "Security type"}}</th><th>ID</th><th>{{t "Rating"}}</th></tr>{{range .Security}}<tr><td>{{.Name}}</td><td>{{.ID}}</td><td class="{{if or (eq .Rating "no authentication") (eq .Rating "weak, unencrypted")}}critical{{else if eq .Rating "anonymous TLS"}}medium{{end}}">{{t .Rating}}</td></tr>{{end}}</table></div>{{end}}
{{with .LDAP}}<h3>LDAP</h3><dl class="kv">{{if .Vendor}}<dt>{{t "Vendor"}}</dt><dd>{{.Vendor}}</dd>{{end}}<dt>{{t "Versions"}}</dt><dd>{{join .Versions ", "}}</dd><dt>{{t "StartTLS advertised"}}</dt><dd>{{t (ynv .StartTLS)}}</dd><dt>{{t "SASL mechanisms"}}</dt><dd>{{join .SASLMechanisms ", "}}</dd><dt>{{t "Anonymous bind"}}</dt><dd>{{.AnonymousBind}}</dd>{{if .NamingContexts}}<dt>{{t "Naming contexts"}}</dt><dd>{{join .NamingContexts "; "}}</dd>{{end}}{{if .DNSHostName}}<dt>{{t "DNS host name"}}</dt><dd>{{.DNSHostName}}</dd>{{end}}{{if .DomainLevel}}<dt>{{t "Domain / forest / DC level"}}</dt><dd>{{.DomainLevel}} / {{.ForestLevel}} / {{.DCLevel}}</dd>{{end}}</dl>{{end}}
{{with .MSSQL}}<h3>SQL Server</h3><dl class="kv">{{if .Product}}<dt>{{t "Product"}}</dt><dd>{{.Product}} ({{.Version}})</dd>{{end}}<dt>{{t "Encryption"}}</dt><dd class="{{if or (eq .EncryptionCode 0) (eq .EncryptionCode 2)}}high{{end}}">{{if .StrictOnly}}{{t "strict (TDS 8.0) only"}}{{else}}{{t .Encryption}}{{end}}</dd><dt>TDS 8.0</dt><dd>{{t (ynv .TDS8)}}</dd><dt>{{t "TLS analysed"}}</dt><dd>{{t (ynv .TLSScanned)}}</dd>{{if .Error}}<dt>{{t "Error"}}</dt><dd>{{.Error}}</dd>{{end}}</dl>{{end}}
{{with .RadSec}}<h3>RadSec</h3><dl class="kv"><dt>{{t "Client certificate required"}}</dt><dd class="{{if not .ClientCertRequested}}high{{end}}">{{t (ynv .ClientCertRequested)}}</dd>{{if .AcceptableCAs}}<dt>{{t "Accepted client CAs"}}</dt><dd>{{join .AcceptableCAs "; "}}</dd>{{end}}<dt>RADIUS/1.1</dt><dd>{{t (ynv .RADIUS11)}}</dd>{{if .Error}}<dt>{{t "Error"}}</dt><dd>{{.Error}}</dd>{{end}}</dl>{{end}}
{{with .MongoDB}}<h3>MongoDB</h3><dl class="kv">{{if .Version}}<dt>{{t "Version"}}</dt><dd>{{.Version}} (wire {{.MaxWireVersion}})</dd>{{end}}<dt>TLS</dt><dd class="{{if not .TLS}}high{{end}}">{{t (ynv .TLS)}}</dd><dt>{{t "Unencrypted connections"}}</dt><dd class="{{if .Plaintext}}medium{{end}}">{{t (ynv .Plaintext)}}</dd><dt>{{t "Client certificate requested"}}</dt><dd>{{t (ynv .ClientCertRequested)}}</dd><dt>{{t "Authentication required"}}</dt><dd>{{t (yn .AuthRequired)}}</dd>{{if .ReplicaSet}}<dt>{{t "Replica set"}}</dt><dd>{{.ReplicaSet}}</dd>{{end}}{{if .Error}}<dt>{{t "Error"}}</dt><dd>{{.Error}}</dd>{{end}}</dl>{{end}}
{{with .Redis}}<h3>{{if .Server}}{{.Server}}{{else}}Redis{{end}}</h3><dl class="kv">{{if .Version}}<dt>{{t "Version"}}</dt><dd>{{.Version}} {{.Mode}}</dd>{{end}}<dt>TLS</dt><dd class="{{if not .TLS}}high{{end}}">{{t (ynv .TLS)}}</dd><dt>{{t "Unencrypted connections"}}</dt><dd class="{{if .Plaintext}}medium{{end}}">{{t (ynv .Plaintext)}}</dd><dt>{{t "Client certificate requested"}}</dt><dd>{{t (ynv .ClientCertRequested)}}</dd><dt>{{t "Authentication required"}}</dt><dd>{{t (yn .AuthRequired)}}</dd><dt>PING</dt><dd class="mono">{{.Reply}}</dd>{{if .Error}}<dt>{{t "Error"}}</dt><dd>{{.Error}}</dd>{{end}}</dl>{{end}}
{{with .CAA}}{{if .Found}}<h3>CAA</h3><p>{{t "at"}} {{.FoundAt}} · DNSSEC {{t (ynv .DNSSEC)}}{{if .Authorized}} · {{t "issuing CA authorized"}}: <b>{{t (yn .Authorized)}}</b>{{end}}</p><div class="scroll"><table class="sortable"><tr><th>{{t "Tag"}}</th><th>{{t "Value"}}</th></tr>{{range .Records}}<tr><td>{{.Tag}}{{if .Critical}} (critical){{end}}</td><td class="mono">{{.Value}}</td></tr>{{end}}</table></div>{{end}}{{end}}
{{with .DANE}}{{if .Records}}<h3>DANE / TLSA</h3><p class="mono">{{.Name}}</p><p>DNSSEC {{t (ynv .DNSSEC)}} · {{t "matches"}} {{t (ynv .Matched)}}</p><div class="scroll"><table class="sortable"><tr><th>{{t "Usage"}}</th><th>{{t "Selector"}}</th><th>{{t "Matching type"}}</th><th>{{t "Data"}}</th><th>{{t "Matches"}}</th></tr>{{range .Records}}<tr><td>{{.Usage}}</td><td>{{.Selector}}</td><td>{{.MatchingType}}</td><td class="mono">{{.Data}}</td><td class="{{if not .Matches}}critical{{end}}">{{t (ynv .Matches)}}</td></tr>{{end}}</table></div>{{end}}{{end}}
{{with .KRB}}<h3>Kerberos</h3><dl class="kv"><dt>{{t "Realm"}}</dt><dd>{{.Realm}}</dd><dt>{{t "Principal"}}</dt><dd>{{.Principal}} ({{.PrincipalStatus}})</dd><dt>{{t "Pre-auth required"}}</dt><dd>{{t (yn .PreauthRequired)}}</dd>{{if .ClockSkew}}<dt>{{t "Clock skew"}}</dt><dd>{{.ClockSkew}}</dd>{{end}}{{if .PreauthEtypes}}<dt>{{t "Pre-auth etypes"}}</dt><dd>{{join .PreauthEtypes ", "}}</dd>{{end}}</dl>
<div class="scroll"><table class="sortable"><tr><th>{{t "Encryption type"}}</th><th>{{t "Supported"}}</th><th>{{t "Strength"}}</th><th>{{t "Note"}}</th></tr>{{range .Etypes}}<tr><td class="mono">{{.Name}}</td><td>{{t (ynv .Supported)}}</td><td><span class="pill {{.Strength}}">{{t .Strength}}</span></td><td class="dim">{{.Note}}</td></tr>{{end}}</table></div>{{end}}
{{with .TLS}}
{{with .Revocation}}<h3>{{t "Revocation"}}</h3><dl class="kv">{{with .OCSP}}<dt>OCSP</dt><dd>{{if .Error}}<span class="high">{{.Error}}</span>{{else}}<b class="{{if ne .Status "good"}}critical{{end}}">{{t .Status}}</b> · {{t "signed by"}} {{t .Signer}} ({{t (ynv .SignatureValid)}}) · {{.ResponseMs}} ms{{end}} <span class="dim mono">{{.URL}}</span></dd>{{end}}{{with .CRL}}<dt>CRL</dt><dd>{{if .Error}}<span class="high">{{.Error}}</span>{{else}}{{t "revoked"}}: <b class="{{if .Revoked}}critical{{end}}">{{t (ynv .Revoked)}}</b> · {{.Entries}} {{t "entries"}} · {{t "signature valid"}} {{t (ynv .SignatureValid)}}{{end}} <span class="dim mono">{{.URL}}</span></dd>{{end}}{{if .MustStaple}}<dt>Must-Staple</dt><dd>{{t "stapled"}}: {{t (ynv .Stapled)}}</dd>{{end}}</dl>{{end}}
{{with .CT}}<h3>{{t "Certificate Transparency"}}</h3><p>{{.Embedded}} {{t "embedded"}} + {{.TLSExtension}} TLS SCTs · {{len .Logs}} {{t "logs"}} · {{t "required"}} {{.Required}}</p>{{with .Search}}{{if not .Error}}<p>crt.sh ({{.Days}} {{t "days"}}, {{.Domain}}): {{.Total}}</p><ul>{{range .Issuers}}<li>{{.Count}} × {{.Issuer}}</li>{{end}}</ul>{{end}}{{end}}{{end}}
{{if .MissingIntermediates}}<div class="qbox"><b>{{t "Missing intermediate certificate(s) — fetched from the AIA URL"}}</b>{{range .MissingIntermediates}}{{template "cert" .}}{{end}}</div>{{end}}
<h3>{{t "Protocols"}}</h3><p>{{range .Protocols}}<span class="pill {{if .Supported}}on{{if legacy .Version}} legacy{{end}}{{else}}off{{end}}">{{.Name}}</span> {{end}}</p>
{{if .CipherSuites}}<h3>{{t "Cipher suites"}}</h3><div class="scroll"><table class="sortable"><tr><th>{{t "Protocol"}}</th><th>{{t "Suite"}}</th><th>{{t "Kex"}}</th><th>{{t "Auth"}}</th><th>{{t "Cipher"}}</th><th>{{t "MAC"}}</th><th>{{t "PFS"}}</th><th>{{t "Strength"}}</th><th>{{t "Params"}}</th><th>{{t "Note"}}</th></tr>
{{range .CipherSuites}}<tr><td>{{.Protocol}}</td><td class="mono">{{.Name}}</td><td>{{.KeyExch}}</td><td>{{.Auth}}</td><td>{{.Cipher}}</td><td>{{.MAC}}</td><td>{{if .PFS}}✓{{end}}</td><td><span class="pill {{.Strength}}">{{t .Strength}}</span></td><td>{{.KexDetail}}</td><td class="dim">{{.Note}}</td></tr>{{end}}</table></div>
{{if .ServerOrder}}<p class="dim">{{t "Server cipher order:"}} {{range $k, $v := .ServerOrder}}{{$k}}: {{if $v}}{{t "server"}}{{else}}{{t "client"}}{{end}} · {{end}}</p>{{end}}{{end}}
{{if .Groups}}<h3>{{t "Key-exchange groups"}}</h3><table class="sortable"><tr><th>{{t "Group"}}</th><th>{{t "Quantum"}}</th><th>{{t "Security bits"}}</th><th>{{t "Strength"}}</th><th>{{t "Seen with"}}</th></tr>{{range .Groups}}<tr><td class="mono">{{.Name}}</td><td><span class="pill {{q .Quantum}}">{{t (q .Quantum)}}</span></td><td>{{.Bits}}</td><td><span class="pill {{.Strength}}">{{t .Strength}}</span></td><td>{{.Protocol}}</td></tr>{{end}}</table>{{end}}
{{if .Vulnerabilities}}<h3>{{t "Vulnerabilities"}}</h3><div class="scroll"><table class="sortable"><tr><th>{{t "Check"}}</th><th>{{t "CVE"}}</th><th>{{t "Status"}}</th><th>{{t "Severity"}}</th><th>{{t "Method"}}</th><th>{{t "Detail"}}</th></tr>{{range .Vulnerabilities}}<tr><td>{{t .Name}}</td><td class="mono">{{.CVE}}</td><td><span class="pill {{vulnClass .Status}}">{{t .Status}}</span></td><td><span class="pill {{sev .Severity}}">{{t (sev .Severity)}}</span></td><td>{{if .Active}}{{t "probed"}}{{else}}{{t "derived"}}{{end}}</td><td class="dim">{{.Detail}}</td></tr>{{end}}</table></div>{{end}}
{{if .Simulations}}<h3>{{t "Client simulations"}}</h3><div class="scroll"><table class="sortable"><tr><th>{{t "Client"}}</th><th>{{t "Protocol"}}</th><th>{{t "Cipher suite"}}</th><th>{{t "Key exchange"}}</th></tr>{{range .Simulations}}<tr><td>{{.Client}}</td>{{if .Error}}<td colspan="3" class="critical">{{.Error}}</td>{{else}}<td>{{.Protocol}}</td><td class="mono">{{.Cipher}}</td><td>{{.Group}} {{if .Quantum}}<span class="pill {{q .Quantum}}">{{t (q .Quantum)}}</span>{{end}}</td>{{end}}</tr>{{end}}</table></div>{{end}}
{{with .HTTP}}<h3>{{t "HTTP"}}</h3>{{if .Error}}<p class="dim">{{.Error}}</p>{{else}}<dl class="kv"><dt>{{t "Status"}}</dt><dd>{{t .Status}}</dd><dt>{{t "Server"}}</dt><dd>{{.Server}}</dd><dt>{{t "HSTS"}}</dt><dd>{{if .HSTS}}{{.HSTS}}{{else}}<span class="medium">not set</span>{{end}}</dd><dt>{{t "Compression"}}</dt><dd>{{if .ContentEncoding}}<span class="low">{{.ContentEncoding}} (BREACH)</span>{{else}}none{{end}}</dd>{{if .HPKP}}<dt>{{t "HPKP"}}</dt><dd>present (deprecated)</dd>{{end}}</dl>{{end}}{{end}}
{{if .SigSchemes}}<p><b>{{t "Signature schemes (TLS 1.2):"}}</b> <span class="mono">{{join .SigSchemes ", "}}</span></p>{{end}}
<h3>{{t "Features"}}</h3><dl class="kv"><dt>{{t "Secure renegotiation"}}</dt><dd>{{t (yn .SecureReneg)}}</dd><dt>{{t "Compression"}}</dt><dd>{{t (yn .Compression)}}</dd><dt>{{t "Fallback SCSV"}}</dt><dd>{{t (yn .FallbackSCSV)}}</dd><dt>{{t "Extended master secret"}}</dt><dd>{{t (yn .ExtMasterSec)}}</dd><dt>{{t "Session tickets"}}</dt><dd>{{t (yn .SessionTicket)}}</dd><dt>{{t "Heartbeat"}}</dt><dd>{{t (yn .Heartbeat)}}</dd><dt>{{t "OCSP stapling"}}</dt><dd>{{t (ynv .OCSPStapled)}}</dd><dt>{{t "ALPN"}}</dt><dd>{{join .ALPN ", "}}</dd><dt>{{t "Chain trusted"}}</dt><dd>{{t (yn .ChainTrusted)}} <span class="dim">{{.ChainError}}</span></dd><dt>{{t "Hostname match"}}</dt><dd>{{t (yn .HostnameMatch)}}</dd>{{if .StartTLS}}<dt>{{t "STARTTLS"}}</dt><dd>{{.StartTLS}}</dd>{{end}}{{if .SNI}}<dt>{{t "SNI"}}</dt><dd>{{.SNI}}</dd>{{end}}</dl>
{{range $i, $ch := .Chains}}<h3>{{t "Certificate chain"}} {{inc $i}}</h3>{{range $ch}}{{template "cert" .}}{{end}}{{end}}
{{end}}
{{with .SSH}}
<p><b>{{t "Banner:"}}</b> <span class="mono">{{.Banner}}</span> · strict KEX: {{t (ynv .StrictKex)}}{{if .Compression}} · compression: {{join .Compression ", "}}{{end}}</p>
{{template "algs" (pair "Key exchange" .KexAlgorithms)}}{{template "algs" (pair "Host key algorithms" .HostKeyAlgs)}}{{template "algs" (pair "Ciphers" .Ciphers)}}{{template "algs" (pair "MACs" .MACs)}}
{{range .HostKeys}}{{template "cert" .}}{{end}}{{range .HostKeyErrors}}<p class="dim">host key: {{.}}</p>{{end}}
{{end}}
</section>{{end}}
{{range .Mail}}<section class="card"><div class="head"><h2 class="mono">mail: {{.Domain}}</h2></div>{{if .Error}}<p class="critical">{{.Error}}</p>{{end}}
<dl class="kv"><dt>{{t "MX"}}</dt><dd class="mono">{{join .MX ", "}}</dd><dt>{{t "MTA-STS"}}</dt><dd>{{if .MTASTSTXT}}mode {{.MTASTSMode}} · mx {{join .MTASTSMx " "}} · max_age {{.MTASTSMaxAge}}s{{else}}none{{end}}</dd><dt>{{t "TLS-RPT"}}</dt><dd>{{if .TLSRPT}}{{.TLSRPT}}{{else}}none{{end}}</dd></dl>
{{template "findings" .Findings}}</section>{{end}}
{{range .Files}}<section class="card"><div class="head"><h2 class="mono">{{.Name}}</h2><span class="dim">{{.Size}} {{t "bytes"}}{{if .Format}} · {{.Format}}{{end}}</span></div>
{{range .Errors}}<p class="critical">{{.}}</p>{{end}}{{range .Items}}{{template "cert" .}}{{end}}</section>{{end}}
</main>
<script>
(function(){
var R={critical:0,high:1,medium:2,low:3,info:4,ok:5,insecure:0,weak:1,acceptable:2,strong:3,"a+":0,a:1,"a-":2,b:3,c:4,d:5,e:6,f:7,t:8,m:9,
"tls 1.3":0,"tls 1.2":1,"tls 1.1":2,"tls 1.0":3,sslv3:4,sslv2:5,vulnerable:0,inconclusive:1,"not tested":2,"not vulnerable":3,
"post-quantum":0,"pq-hybrid":1,"quantum-vulnerable":2};
function key(c){if(!c)return"";var v=(c.getAttribute("data-sort")||c.textContent).trim().toLowerCase();
if(/^-?\d+(\.\d+)?$/.test(v))return[0,parseFloat(v)];var w=v.split(/\s+\(/)[0];if(w in R)return[0,R[w]];return[1,v];}
function cmp(a,b){if(a[0]!==b[0])return a[0]-b[0];return a[1]<b[1]?-1:a[1]>b[1]?1:0;}
document.querySelectorAll("table.sortable").forEach(function(t){var hs=t.rows[0].cells;
Array.prototype.forEach.call(hs,function(th,i){th.tabIndex=0;th.setAttribute("role","button");
function go(){var asc=th.getAttribute("aria-sort")!=="ascending";Array.prototype.forEach.call(hs,function(h){h.removeAttribute("aria-sort")});
th.setAttribute("aria-sort",asc?"ascending":"descending");var rows=Array.prototype.slice.call(t.rows,1);
rows.sort(function(a,b){return cmp(key(a.cells[i]),key(b.cells[i]))*(asc?1:-1)});rows.forEach(function(r){r.parentNode.appendChild(r)});}
th.addEventListener("click",go);th.addEventListener("keydown",function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();go();}});});});
})();
</script></body></html>
{{define "findings"}}{{if .}}<div class="scroll"><table class="sortable"><tr><th>{{t "Severity"}}</th><th>{{t "Category"}}</th><th>{{t "Finding"}}</th><th>{{t "Detail"}}</th></tr>{{range .}}<tr><td><span class="pill {{sev .Severity}}">{{t (sev .Severity)}}</span></td><td>{{.Category}}</td><td>{{title .Title}}</td><td class="dim">{{.Detail}}</td></tr>{{end}}</table></div>{{end}}{{end}}
{{define "algs"}}<h3>{{t .Title}}</h3><div class="scroll"><table class="sortable"><tr><th>{{t "Algorithm"}}</th><th>{{t "Strength"}}</th><th>{{t "Quantum"}}</th><th>{{t "Note"}}</th></tr>{{range .Algs}}<tr><td class="mono">{{.Name}}</td><td><span class="pill {{.Strength}}">{{t .Strength}}</span></td><td>{{if .Quantum}}<span class="pill {{q .Quantum}}">{{t (q .Quantum)}}</span>{{end}}</td><td class="dim">{{.Note}}</td></tr>{{end}}</table></div>{{end}}
{{define "cert"}}<div class="cert"><b>{{t (kind .Kind)}}</b>{{if .Source}} <span class="dim">{{.Source}}</span>{{end}}
<dl class="kv">{{if .Subject}}<dt>{{t "Subject"}}</dt><dd>{{.Subject}}</dd>{{end}}{{if .Issuer}}<dt>{{t "Issuer"}}</dt><dd>{{.Issuer}}</dd>{{end}}{{if .SANs}}<dt>{{t "SANs"}}</dt><dd class="mono">{{join .SANs ", "}}</dd>{{end}}
{{if .NotAfter}}<dt>{{t "Validity"}}</dt><dd>{{if .NotBefore}}{{date .NotBefore}} → {{end}}{{date .NotAfter}}{{if .DaysLeft}} ({{deref .DaysLeft}} {{t "days left"}}){{end}}</dd>{{end}}
{{if .KeyAlgorithm}}<dt>{{t "Public key"}}</dt><dd>{{keydesc .}} {{if .KeyQuantum}}<span class="pill {{q .KeyQuantum}}">{{t (q .KeyQuantum)}}</span>{{end}}</dd>{{end}}
{{if .SignatureAlgorithm}}<dt>{{t "Signature"}}</dt><dd>{{.SignatureAlgorithm}} {{if .SigQuantum}}<span class="pill {{q .SigQuantum}}">{{t (q .SigQuantum)}}</span>{{end}}</dd>{{end}}
{{if .Serial}}<dt>{{t "Serial"}}</dt><dd class="mono">{{.Serial}}</dd>{{end}}{{if .KeyUsage}}<dt>{{t "Key usage"}}</dt><dd>{{join .KeyUsage ", "}}</dd>{{end}}{{if .ExtKeyUsage}}<dt>{{t "Extended key usage"}}</dt><dd>{{join .ExtKeyUsage ", "}}</dd>{{end}}
{{if .SSHCertType}}<dt>{{t "SSH certificate"}}</dt><dd>{{.SSHCertType}} · key id {{.SSHKeyID}}</dd><dt>{{t "Principals"}}</dt><dd>{{join .SSHPrincipals ", "}}</dd><dt>{{t "Signing CA"}}</dt><dd class="mono">{{.SSHCAKey}}</dd>{{end}}
{{if .Comment}}<dt>{{t "Comment"}}</dt><dd>{{.Comment}}</dd>{{end}}{{if .FingerprintSHA256}}<dt>{{t "SHA-256"}}</dt><dd class="mono">{{.FingerprintSHA256}}</dd>{{end}}{{if .SPKISHA256}}<dt>{{t "SPKI pin"}}</dt><dd class="mono">{{.SPKISHA256}}</dd>{{end}}</dl>
{{template "findings" .Findings}}</div>{{end}}
`))

type algSection struct {
	Title string
	Algs  []model.SSHAlgorithm
}

func writeHTML(w io.Writer, r *model.ScanResult, lang string) error {
	tm, err := htmlTmpl.Clone()
	if err != nil {
		return err
	}
	tm.Funcs(template.FuncMap{
		"t":     func(s any) string { return i18n.T(lang, fmt.Sprint(s)) },
		"title": func(s string) string { return i18n.Title(lang, s) },
		"lang":  func() string { return lang },
	})
	return tm.Execute(w, r)
}
