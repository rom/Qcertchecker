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
	"supported": func(p []model.ProtocolSupport) []model.ProtocolSupport { return p },
	"legacy":    func(v uint16) bool { return v < 0x0303 },
	"inc":       func(i int) int { return i + 1 },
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
</style></head><body><main>
<h1>🔐 {{.Tool}} report</h1>
<p class="dim">{{.Tool}} {{.Version}} · {{.Started.Format "2006-01-02 15:04:05 MST"}}{{if .Targets}} · targets: {{join .Targets ", "}}{{end}}</p>
{{if .Services}}<div class="card scroll"><h2>Summary</h2><table><tr><th>Service</th><th>Protocol</th><th>Grade</th><th>PQ key exchange</th><th>Top finding</th></tr>
{{range .Services}}<tr><td class="mono">{{.Host}}:{{.Port}}</td><td>{{.Protocol}}</td><td><span class="grade {{gradeClass .Grade}}">{{if .Grade}}{{.Grade}}{{else}}–{{end}}</span></td>
<td>{{with .Quantum}}<span class="pill {{q .KeyExchange}}">{{q .KeyExchange}}</span>{{end}}</td>
<td>{{if .Findings}}{{with index .Findings 0}}<span class="pill {{sev .Severity}}">{{sev .Severity}}</span> {{.Title}}{{end}}{{else if .Error}}<span class="dim">{{.Error}}</span>{{end}}</td></tr>{{end}}
</table></div>{{end}}
{{range .Services}}<section class="card">
<div class="head"><span class="grade {{gradeClass .Grade}}">{{if .Grade}}{{.Grade}}{{else}}–{{end}}</span><h2 class="mono">{{.Host}}:{{.Port}}</h2><span class="pill">{{upper .Protocol}}</span>{{if .IP}}<span class="dim">{{.IP}}</span>{{end}}<span class="dim">{{.Duration}}</span></div>
{{if .Error}}<p class="critical">Error: {{.Error}}</p>{{end}}
{{with .Quantum}}<div class="qbox"><b>Quantum readiness</b> — key exchange <span class="pill {{q .KeyExchange}}">{{q .KeyExchange}}</span> authentication <span class="pill {{q .Authentication}}">{{q .Authentication}}</span><br>{{.Verdict}}{{if .PQAlgorithms}} <span class="dim">({{join .PQAlgorithms ", "}})</span>{{end}}</div>{{end}}
{{template "findings" .Findings}}
{{with .TLS}}
<h3>Protocols</h3><p>{{range .Protocols}}<span class="pill {{if .Supported}}on{{if legacy .Version}} legacy{{end}}{{else}}off{{end}}">{{.Name}}</span> {{end}}</p>
{{if .CipherSuites}}<h3>Cipher suites</h3><div class="scroll"><table><tr><th>Protocol</th><th>Suite</th><th>Kex</th><th>Auth</th><th>Cipher</th><th>MAC</th><th>PFS</th><th>Strength</th><th>Params</th><th>Note</th></tr>
{{range .CipherSuites}}<tr><td>{{.Protocol}}</td><td class="mono">{{.Name}}</td><td>{{.KeyExch}}</td><td>{{.Auth}}</td><td>{{.Cipher}}</td><td>{{.MAC}}</td><td>{{if .PFS}}✓{{end}}</td><td><span class="pill {{.Strength}}">{{.Strength}}</span></td><td>{{.KexDetail}}</td><td class="dim">{{.Note}}</td></tr>{{end}}</table></div>
{{if .ServerOrder}}<p class="dim">Server cipher order: {{range $k, $v := .ServerOrder}}{{$k}}: {{if $v}}server{{else}}client{{end}} · {{end}}</p>{{end}}{{end}}
{{if .Groups}}<h3>Key-exchange groups</h3><table><tr><th>Group</th><th>Quantum</th><th>Security bits</th><th>Strength</th><th>Seen with</th></tr>{{range .Groups}}<tr><td class="mono">{{.Name}}</td><td><span class="pill {{q .Quantum}}">{{q .Quantum}}</span></td><td>{{.Bits}}</td><td><span class="pill {{.Strength}}">{{.Strength}}</span></td><td>{{.Protocol}}</td></tr>{{end}}</table>{{end}}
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
{{range .Files}}<section class="card"><div class="head"><h2 class="mono">{{.Name}}</h2><span class="dim">{{.Size}} bytes{{if .Format}} · {{.Format}}{{end}}</span></div>
{{range .Errors}}<p class="critical">{{.}}</p>{{end}}{{range .Items}}{{template "cert" .}}{{end}}</section>{{end}}
</main></body></html>
{{define "findings"}}{{if .}}<div class="scroll"><table><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th></tr>{{range .}}<tr><td><span class="pill {{sev .Severity}}">{{sev .Severity}}</span></td><td>{{.Category}}</td><td>{{.Title}}</td><td class="dim">{{.Detail}}</td></tr>{{end}}</table></div>{{end}}{{end}}
{{define "algs"}}<h3>{{.Title}}</h3><div class="scroll"><table><tr><th>Algorithm</th><th>Strength</th><th>Quantum</th><th>Note</th></tr>{{range .Algs}}<tr><td class="mono">{{.Name}}</td><td><span class="pill {{.Strength}}">{{.Strength}}</span></td><td>{{if .Quantum}}<span class="pill {{q .Quantum}}">{{q .Quantum}}</span>{{end}}</td><td class="dim">{{.Note}}</td></tr>{{end}}</table></div>{{end}}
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
