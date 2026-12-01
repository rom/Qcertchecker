package report

import (
	"fmt"
	"html/template"
	"io"
	"strings"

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
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Tool}} report</title>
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
<h1>🔐 {{.Tool}} report</h1>
<p class="dim">{{.Tool}} {{.Version}} · {{.Started.Format "2006-01-02 15:04:05 MST"}}{{if .Targets}} · targets: {{join .Targets ", "}}{{end}}</p>
{{if .Services}}<div class="card scroll"><h2>Summary</h2>
{{with .Stats}}<div class="tiles"><div class="tile"><b>{{.Services}}</b><span>services</span></div>
{{range $v := versions}}<div class="tile {{if and (gt (index $.Stats.ByTLSVersion $v) 0) (legacyName $v)}}bad{{end}}"><b>{{index $.Stats.ByTLSVersion $v}}</b><span>{{$v}}</span></div>{{end}}
<div class="tile"><b>{{.PQKeyExchange}}</b><span>PQ key exchange</span></div><div class="tile {{if .Expired}}bad{{end}}"><b>{{.Expired}}</b><span>expired certs</span></div><div class="tile"><b>{{.ExpiringSoon}}</b><span>expiring certs</span></div>
{{range $g, $n := .ByGrade}}<div class="tile"><b>{{$n}}</b><span>grade {{$g}}</span></div>{{end}}</div>{{end}}
<p class="dim">Click a column header to sort.</p>
<table class="sortable"><tr><th>Service</th><th>Protocol</th><th>Newest version</th><th>Grade</th><th>PQ key exchange</th><th>Cert days left</th><th>Top finding</th></tr>
{{range .Services}}<tr><td class="mono">{{.Host}}:{{.Port}}{{if .Service}} <span class="dim">{{.Service}}</span>{{end}}</td><td>{{.Protocol}}</td><td>{{.TLSVersion}}</td><td><span class="grade {{gradeClass .Grade}}">{{if .Grade}}{{.Grade}}{{else}}–{{end}}</span>{{if .GradeIfTrusted}} <span class="dim">({{.GradeIfTrusted}} if trusted)</span>{{end}}</td>
<td>{{with .Quantum}}<span class="pill {{q .KeyExchange}}">{{q .KeyExchange}}</span>{{end}}</td><td data-sort="{{if .CertDaysLeft}}{{deref .CertDaysLeft}}{{else}}99999{{end}}">{{if .CertDaysLeft}}{{deref .CertDaysLeft}}{{end}}</td>
<td data-sort="{{if .Findings}}{{with index .Findings 0}}{{sev .Severity}}{{end}}{{end}}">{{if .Findings}}{{with index .Findings 0}}<span class="pill {{sev .Severity}}">{{sev .Severity}}</span> {{.Title}}{{end}}{{else if .Error}}<span class="dim">{{.Error}}</span>{{end}}</td></tr>{{end}}
</table></div>{{end}}
{{range .Services}}<section class="card">
<div class="head"><span class="grade {{gradeClass .Grade}}">{{if .Grade}}{{.Grade}}{{else}}–{{end}}</span>{{if .GradeIfTrusted}}<span class="dim">{{.GradeIfTrusted}} if trusted</span>{{end}}<h2 class="mono">{{.Host}}:{{.Port}}</h2>{{if .Service}}<span class="dim">{{.Service}}</span>{{end}}<span class="pill">{{upper .Protocol}}</span>{{if .TLSVersion}}<span class="pill {{versionClass .TLSVersion}}">{{.TLSVersion}}</span>{{end}}{{if .CertDaysLeft}}<span class="pill {{if lt (deref .CertDaysLeft) 0}}critical{{end}}">cert {{deref .CertDaysLeft}} days</span>{{end}}{{if .IP}}<span class="dim">{{.IP}}</span>{{end}}<span class="dim">{{.Duration}}</span></div>
{{if .Error}}<p class="critical">Error: {{.Error}}</p>{{end}}
{{if .GradeCaps}}<p class="dim">Grade limited by: {{join .GradeCaps "; "}}</p>{{end}}
{{with .Quantum}}<div class="qbox"><b>Quantum readiness</b> — key exchange <span class="pill {{q .KeyExchange}}">{{q .KeyExchange}}</span> authentication <span class="pill {{q .Authentication}}">{{q .Authentication}}</span><br>{{.Verdict}}{{if .PQAlgorithms}} <span class="dim">({{join .PQAlgorithms ", "}})</span>{{end}}</div>{{end}}
{{template "findings" .Findings}}
{{with .RDP}}<h3>RDP security negotiation</h3><p>NLA required: <b>{{ynv .NLARequired}}</b> · standard RDP security: <b class="{{if .StandardSecurity}}critical{{end}}">{{ynv .StandardSecurity}}</b></p>
<div class="scroll"><table class="sortable"><tr><th>Security layer</th><th>Supported</th><th>Detail</th></tr>{{range .Protocols}}<tr><td>{{.Name}}</td><td>{{ynv .Supported}}</td><td class="dim">{{.Detail}}</td></tr>{{end}}</table></div>{{end}}
{{with .IKE}}<h3>IKE / IPsec (UDP {{.Port}}{{if .NATT}}, NAT-T{{end}})</h3><dl class="kv"><dt>IKEv2</dt><dd>{{ynv .IKEv2}}</dd><dt>IKEv1 main mode</dt><dd>{{ynv .IKEv1MainMode}}</dd><dt>IKEv1 aggressive</dt><dd class="{{if .IKEv1Aggressive}}high{{end}}">{{ynv .IKEv1Aggressive}}{{if .IKEv1AggressivePSK}} (pre-shared key — crackable){{end}}</dd><dt>Preferred group</dt><dd>{{.PreferredGroup}}</dd><dt>Cookie / fragmentation / intermediate</dt><dd>{{ynv .CookieRequired}} / {{ynv .Fragmentation}} / {{ynv .Intermediate}}</dd><dt>CERTREQ CAs</dt><dd>{{.CertRequests}}</dd>{{if .VendorIDs}}<dt>Vendor IDs</dt><dd>{{join .VendorIDs ", "}}</dd>{{end}}</dl>
<div class="scroll"><table class="sortable"><tr><th>Type</th><th>Transform</th><th>Supported</th><th>Strength</th><th>Quantum</th><th>Note</th></tr>{{range .Transforms}}<tr><td>{{.Type}}</td><td class="mono">{{.Name}}</td><td>{{ynv .Supported}}</td><td><span class="pill {{.Strength}}">{{.Strength}}</span></td><td>{{if .Quantum}}<span class="pill {{q .Quantum}}">{{q .Quantum}}</span>{{end}}</td><td class="dim">{{.Note}}</td></tr>{{end}}</table></div>{{end}}
{{with .DNS}}{{if .Zone}}<h3>DNSSEC: {{.Zone}}</h3><dl class="kv"><dt>Resolver</dt><dd>{{.Resolver}}</dd><dt>Signed</dt><dd>{{ynv .Signed}}</dd><dt>Secure chain</dt><dd class="{{if and .Signed (not .Secure)}}critical{{end}}">{{ynv .Secure}}</dd>{{if .Denial}}<dt>Denial of existence</dt><dd>{{.Denial}}{{if eq .Denial "NSEC3"}} (iterations {{.NSEC3Iter}}, salt "{{.NSEC3Salt}}", opt-out {{ynv .NSEC3OptOut}}){{end}}</dd>{{end}}</dl>
{{if .Keys}}<div class="scroll"><table class="sortable"><tr><th>DNSKEY tag</th><th>Role</th><th>Algorithm</th><th>Bits</th><th>Strength</th></tr>{{range .Keys}}<tr><td>{{.Tag}}</td><td>{{.Role}}</td><td>{{.AlgName}}</td><td>{{.Bits}}</td><td><span class="pill {{.Strength}}">{{.Strength}}</span></td></tr>{{end}}</table></div>{{end}}
{{if .DS}}<div class="scroll"><table class="sortable"><tr><th>DS tag</th><th>Algorithm</th><th>Digest</th><th>Matches DNSKEY</th></tr>{{range .DS}}<tr><td>{{.Tag}}</td><td>{{.Algorithm}}</td><td>{{.DigestName}}</td><td class="{{if not .Matches}}critical{{end}}">{{ynv .Matches}}</td></tr>{{end}}</table></div>{{end}}
{{if .Signatures}}<div class="scroll"><table class="sortable"><tr><th>RRSIG covers</th><th>Key tag</th><th>Expires</th><th>Days left</th><th>Valid</th></tr>{{range .Signatures}}<tr><td>{{.Covers}}</td><td>{{.Tag}}</td><td>{{.Expiration.Format "2006-01-02 15:04"}}</td><td>{{.DaysLeft}}</td><td>{{if .Valid}}{{yn .Valid}}{{else}}—{{end}} <span class="dim">{{.Error}}</span></td></tr>{{end}}</table></div>{{end}}
{{if .Nameservers}}<div class="scroll"><table class="sortable"><tr><th>Nameserver</th><th>IP</th><th>UDP</th><th>TCP</th><th>SOA serial</th><th>Recursion</th><th>Error</th></tr>{{range .Nameservers}}<tr><td class="mono">{{.Name}}</td><td>{{.IP}}</td><td>{{ynv .UDP}}</td><td>{{ynv .TCP}}</td><td>{{.Serial}}</td><td>{{ynv .Recursion}}</td><td class="dim">{{.Error}}</td></tr>{{end}}</table></div>{{end}}
{{else}}<h3>DNS server</h3><dl class="kv"><dt>UDP / TCP / EDNS</dt><dd>{{ynv .UDP}} / {{ynv .TCP}} / {{ynv .EDNS}}</dd><dt>Recursive</dt><dd>{{ynv .Recursive}}</dd><dt>Open resolver</dt><dd class="{{if .OpenResolver}}critical{{end}}">{{ynv .OpenResolver}}</dd><dt>Validates DNSSEC</dt><dd>{{yn .Validates}}</dd>{{if .Version}}<dt>Version</dt><dd>{{.Version}}</dd>{{end}}</dl>{{end}}{{end}}
{{with .TLS}}
<h3>Protocols</h3><p>{{range .Protocols}}<span class="pill {{if .Supported}}on{{if legacy .Version}} legacy{{end}}{{else}}off{{end}}">{{.Name}}</span> {{end}}</p>
{{if .CipherSuites}}<h3>Cipher suites</h3><div class="scroll"><table class="sortable"><tr><th>Protocol</th><th>Suite</th><th>Kex</th><th>Auth</th><th>Cipher</th><th>MAC</th><th>PFS</th><th>Strength</th><th>Params</th><th>Note</th></tr>
{{range .CipherSuites}}<tr><td>{{.Protocol}}</td><td class="mono">{{.Name}}</td><td>{{.KeyExch}}</td><td>{{.Auth}}</td><td>{{.Cipher}}</td><td>{{.MAC}}</td><td>{{if .PFS}}✓{{end}}</td><td><span class="pill {{.Strength}}">{{.Strength}}</span></td><td>{{.KexDetail}}</td><td class="dim">{{.Note}}</td></tr>{{end}}</table></div>
{{if .ServerOrder}}<p class="dim">Server cipher order: {{range $k, $v := .ServerOrder}}{{$k}}: {{if $v}}server{{else}}client{{end}} · {{end}}</p>{{end}}{{end}}
{{if .Groups}}<h3>Key-exchange groups</h3><table class="sortable"><tr><th>Group</th><th>Quantum</th><th>Security bits</th><th>Strength</th><th>Seen with</th></tr>{{range .Groups}}<tr><td class="mono">{{.Name}}</td><td><span class="pill {{q .Quantum}}">{{q .Quantum}}</span></td><td>{{.Bits}}</td><td><span class="pill {{.Strength}}">{{.Strength}}</span></td><td>{{.Protocol}}</td></tr>{{end}}</table>{{end}}
{{if .Vulnerabilities}}<h3>Vulnerabilities</h3><div class="scroll"><table class="sortable"><tr><th>Check</th><th>CVE</th><th>Status</th><th>Severity</th><th>Method</th><th>Detail</th></tr>{{range .Vulnerabilities}}<tr><td>{{.Name}}</td><td class="mono">{{.CVE}}</td><td><span class="pill {{vulnClass .Status}}">{{.Status}}</span></td><td><span class="pill {{sev .Severity}}">{{sev .Severity}}</span></td><td>{{if .Active}}probed{{else}}derived{{end}}</td><td class="dim">{{.Detail}}</td></tr>{{end}}</table></div>{{end}}
{{if .Simulations}}<h3>Client simulations</h3><div class="scroll"><table class="sortable"><tr><th>Client</th><th>Protocol</th><th>Cipher suite</th><th>Key exchange</th></tr>{{range .Simulations}}<tr><td>{{.Client}}</td>{{if .Error}}<td colspan="3" class="critical">{{.Error}}</td>{{else}}<td>{{.Protocol}}</td><td class="mono">{{.Cipher}}</td><td>{{.Group}} {{if .Quantum}}<span class="pill {{q .Quantum}}">{{q .Quantum}}</span>{{end}}</td>{{end}}</tr>{{end}}</table></div>{{end}}
{{with .HTTP}}<h3>HTTP</h3>{{if .Error}}<p class="dim">{{.Error}}</p>{{else}}<dl class="kv"><dt>Status</dt><dd>{{.Status}}</dd><dt>Server</dt><dd>{{.Server}}</dd><dt>HSTS</dt><dd>{{if .HSTS}}{{.HSTS}}{{else}}<span class="medium">not set</span>{{end}}</dd><dt>Compression</dt><dd>{{if .ContentEncoding}}<span class="low">{{.ContentEncoding}} (BREACH)</span>{{else}}none{{end}}</dd>{{if .HPKP}}<dt>HPKP</dt><dd>present (deprecated)</dd>{{end}}</dl>{{end}}{{end}}
{{if .SigSchemes}}<p><b>Signature schemes (TLS 1.2):</b> <span class="mono">{{join .SigSchemes ", "}}</span></p>{{end}}
<h3>Features</h3><dl class="kv"><dt>Secure renegotiation</dt><dd>{{yn .SecureReneg}}</dd><dt>Compression</dt><dd>{{yn .Compression}}</dd><dt>Fallback SCSV</dt><dd>{{yn .FallbackSCSV}}</dd><dt>Extended master secret</dt><dd>{{yn .ExtMasterSec}}</dd><dt>Session tickets</dt><dd>{{yn .SessionTicket}}</dd><dt>Heartbeat</dt><dd>{{yn .Heartbeat}}</dd><dt>OCSP stapling</dt><dd>{{ynv .OCSPStapled}}</dd><dt>ALPN</dt><dd>{{join .ALPN ", "}}</dd><dt>Chain trusted</dt><dd>{{yn .ChainTrusted}} <span class="dim">{{.ChainError}}</span></dd><dt>Hostname match</dt><dd>{{yn .HostnameMatch}}</dd>{{if .StartTLS}}<dt>STARTTLS</dt><dd>{{.StartTLS}}</dd>{{end}}{{if .SNI}}<dt>SNI</dt><dd>{{.SNI}}</dd>{{end}}</dl>
{{range $i, $ch := .Chains}}<h3>Certificate chain {{inc $i}}</h3>{{range $ch}}{{template "cert" .}}{{end}}{{end}}
{{end}}
{{with .SSH}}
<p><b>Banner:</b> <span class="mono">{{.Banner}}</span> · strict KEX: {{ynv .StrictKex}}{{if .Compression}} · compression: {{join .Compression ", "}}{{end}}</p>
{{template "algs" (pair "Key exchange" .KexAlgorithms)}}{{template "algs" (pair "Host key algorithms" .HostKeyAlgs)}}{{template "algs" (pair "Ciphers" .Ciphers)}}{{template "algs" (pair "MACs" .MACs)}}
{{range .HostKeys}}{{template "cert" .}}{{end}}{{range .HostKeyErrors}}<p class="dim">host key: {{.}}</p>{{end}}
{{end}}
</section>{{end}}
{{range .Mail}}<section class="card"><div class="head"><h2 class="mono">mail: {{.Domain}}</h2></div>{{if .Error}}<p class="critical">{{.Error}}</p>{{end}}
<dl class="kv"><dt>MX</dt><dd class="mono">{{join .MX ", "}}</dd><dt>MTA-STS</dt><dd>{{if .MTASTSTXT}}mode {{.MTASTSMode}} · mx {{join .MTASTSMx " "}} · max_age {{.MTASTSMaxAge}}s{{else}}none{{end}}</dd><dt>TLS-RPT</dt><dd>{{if .TLSRPT}}{{.TLSRPT}}{{else}}none{{end}}</dd></dl>
{{template "findings" .Findings}}</section>{{end}}
{{range .Files}}<section class="card"><div class="head"><h2 class="mono">{{.Name}}</h2><span class="dim">{{.Size}} bytes{{if .Format}} · {{.Format}}{{end}}</span></div>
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
{{define "findings"}}{{if .}}<div class="scroll"><table class="sortable"><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th></tr>{{range .}}<tr><td><span class="pill {{sev .Severity}}">{{sev .Severity}}</span></td><td>{{.Category}}</td><td>{{.Title}}</td><td class="dim">{{.Detail}}</td></tr>{{end}}</table></div>{{end}}{{end}}
{{define "algs"}}<h3>{{.Title}}</h3><div class="scroll"><table class="sortable"><tr><th>Algorithm</th><th>Strength</th><th>Quantum</th><th>Note</th></tr>{{range .Algs}}<tr><td class="mono">{{.Name}}</td><td><span class="pill {{.Strength}}">{{.Strength}}</span></td><td>{{if .Quantum}}<span class="pill {{q .Quantum}}">{{q .Quantum}}</span>{{end}}</td><td class="dim">{{.Note}}</td></tr>{{end}}</table></div>{{end}}
{{define "cert"}}<div class="cert"><b>{{kind .Kind}}</b>{{if .Source}} <span class="dim">{{.Source}}</span>{{end}}
<dl class="kv">{{if .Subject}}<dt>Subject</dt><dd>{{.Subject}}</dd>{{end}}{{if .Issuer}}<dt>Issuer</dt><dd>{{.Issuer}}</dd>{{end}}{{if .SANs}}<dt>SANs</dt><dd class="mono">{{join .SANs ", "}}</dd>{{end}}
{{if .NotAfter}}<dt>Validity</dt><dd>{{if .NotBefore}}{{date .NotBefore}} → {{end}}{{date .NotAfter}}{{if .DaysLeft}} ({{deref .DaysLeft}} days left){{end}}</dd>{{end}}
{{if .KeyAlgorithm}}<dt>Public key</dt><dd>{{keydesc .}} {{if .KeyQuantum}}<span class="pill {{q .KeyQuantum}}">{{q .KeyQuantum}}</span>{{end}}</dd>{{end}}
{{if .SignatureAlgorithm}}<dt>Signature</dt><dd>{{.SignatureAlgorithm}} {{if .SigQuantum}}<span class="pill {{q .SigQuantum}}">{{q .SigQuantum}}</span>{{end}}</dd>{{end}}
{{if .Serial}}<dt>Serial</dt><dd class="mono">{{.Serial}}</dd>{{end}}{{if .KeyUsage}}<dt>Key usage</dt><dd>{{join .KeyUsage ", "}}</dd>{{end}}{{if .ExtKeyUsage}}<dt>Extended key usage</dt><dd>{{join .ExtKeyUsage ", "}}</dd>{{end}}
{{if .SSHCertType}}<dt>SSH certificate</dt><dd>{{.SSHCertType}} · key id {{.SSHKeyID}}</dd><dt>Principals</dt><dd>{{join .SSHPrincipals ", "}}</dd><dt>Signing CA</dt><dd class="mono">{{.SSHCAKey}}</dd>{{end}}
{{if .Comment}}<dt>Comment</dt><dd>{{.Comment}}</dd>{{end}}{{if .FingerprintSHA256}}<dt>SHA-256</dt><dd class="mono">{{.FingerprintSHA256}}</dd>{{end}}{{if .SPKISHA256}}<dt>SPKI pin</dt><dd class="mono">{{.SPKISHA256}}</dd>{{end}}</dl>
{{template "findings" .Findings}}</div>{{end}}
`))

type algSection struct {
	Title string
	Algs  []model.SSHAlgorithm
}

func writeHTML(w io.Writer, r *model.ScanResult) error {
	return htmlTmpl.Execute(w, r)
}
