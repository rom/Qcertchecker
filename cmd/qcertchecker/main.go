// Command qcertchecker inspects the cryptography of TLS and SSH services —
// protocol versions, cipher suites, key-exchange groups (including
// post-quantum hybrids), certificate chains, SSH algorithms and host keys —
// and analyses certificate and key files. It runs as a CLI or a web GUI.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rom/qcertchecker/internal/certcache"
	"github.com/rom/qcertchecker/internal/certfile"
	"github.com/rom/qcertchecker/internal/certinfo"
	"github.com/rom/qcertchecker/internal/i18n"
	"github.com/rom/qcertchecker/internal/model"
	"github.com/rom/qcertchecker/internal/report"
	"github.com/rom/qcertchecker/internal/scanner"
	"github.com/rom/qcertchecker/internal/tlsscan"
	"github.com/rom/qcertchecker/internal/version"
	"github.com/rom/qcertchecker/internal/web"
	"github.com/rom/qcertchecker/internal/wgscan"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

type options struct {
	ports, protocol, starttls, sni string
	quick, safe, desc              bool
	expiryWarn, expiryCrit, port   int
	sortKey                        string
	disable, enable, resolver      string
	lang                           string
	krbRealm, krbUser              string
	snmpCommunities                string
	wgConfigFile                   string
	wgConfig                       *wgscan.Config
	quic                           bool
	crtshDays                      int
	noAIA                          bool
	sigWarn, sigCrit               int
	cachePath                      string
	noCache, cacheList, cacheClear bool
	cacheExclude, cacheUnexclude   multiFlag
	cacheDrop                      multiFlag
	timeout                        time.Duration
	concurrency                    int
	files, targetFiles             multiFlag
	format, out                    string
	noColor, quiet, verbose        bool
	failOn                         string
	web                            bool
	listen, webUser, webPass       string
	maxEndpoints                   int
	showVersion                    bool
}

const usageText = `qcertchecker — TLS & SSH crypto inspector, certificate analyser, post-quantum readiness

Usage:
  qcertchecker [flags] TARGET...          scan services
  qcertchecker -f cert.pem [-f key.pub]   analyse certificate / key files
  qcertchecker --web                      start the web GUI

Targets: host, host:port, [v6]:port, ssh://host, https://host, smtp://host:587,
         10.0.0.0/28, 10.0.0.1-20, 10.0.0.*  (ports default to 22,443)
         mx:example.com  → the domain's MX hosts on port 25 (STARTTLS) + MTA-STS/TLS-RPT
         ike://vpn.example.com → IKE/IPsec on UDP 500 and 4500
         dnssec:example.com[@resolver] → DNSSEC zone check;  host:53 → DNS server checks
         host:3389 → RDP security negotiation + TLS
         smb://host (445) → SMB dialects, signing, encryption, NTLM info
         kerberos://REALM@kdc (88) → Kerberos etypes, pre-auth, clock skew
         snmp://host (UDP 161) → SNMPv3 engine discovery, v1/v2c community check
         openvpn://host, openvpn+tcp://host (1194) → tls-auth/tls-crypt check + TLS analysis
         wireguard://host (UDP 51820) → presence; handshake check with --wg-config
         quic://host, h3://host (UDP 443), doq://host (UDP 853) → QUIC versions, TLS 1.3, groups, certificate

Examples:
  qcertchecker example.com
  qcertchecker -p 443,8443 --format html -o report.html example.com
  qcertchecker ssh://git.example.org mail.example.org:587 mx:example.org
  qcertchecker -p tls -t 32 --sort grade --desc 192.0.2.0/28
  qcertchecker ike://vpn.example.com dnssec:example.com ns1.example.com:53 rdp.example.com:3389
  qcertchecker --disable ike,dns -p all 192.0.2.0/28
  qcertchecker --web --port 9000
  qcertchecker --cache-list
  qcertchecker --cache-exclude '*.lab.example.com' --cache-drop fp=AB12CD34
  qcertchecker -f chain.pem -f ~/.ssh/known_hosts -f server.p7b
  openssl s_client -connect example.com:443 -showcerts </dev/null | qcertchecker -f -

Flags:
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var o options
	fs := flag.NewFlagSet("qcertchecker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usageText)
		fs.PrintDefaults()
	}
	str := func(p *string, names []string, def, help string) {
		for _, n := range names {
			fs.StringVar(p, n, def, help)
		}
	}
	str(&o.ports, []string{"ports", "p"}, "", "ports: 443,22 / 8000-8010 / 'common' / 'tls' (every known TLS, STARTTLS and SSH port); default 22,443 unless the target has a port")
	str(&o.protocol, []string{"protocol"}, "auto", "auto | tls | ssh")
	str(&o.starttls, []string{"starttls"}, "auto", "auto | none | "+strings.Join(tlsscan.StartTLSProtocols, " | "))
	str(&o.sni, []string{"sni"}, "", "override the TLS server name (SNI) sent")
	fs.BoolVar(&o.quick, "quick", false, "skip per-suite enumeration, client simulations and vulnerability probes (protocols, groups and certificates only)")
	fs.BoolVar(&o.safe, "safe", false, "skip intrusive vulnerability probes (Heartbleed, CCS injection, ROBOT send malformed messages)")
	fs.IntVar(&o.expiryWarn, "expiry-warn", 30, "certificate expiry soft limit in days (medium finding)")
	fs.IntVar(&o.expiryCrit, "expiry-crit", 7, "certificate expiry hard limit in days (high finding); expired is always critical")
	str(&o.sortKey, []string{"sort"}, "", "sort services by: "+strings.Join(model.SortKeys, ", ")+" (default: target order)")
	fs.BoolVar(&o.desc, "desc", false, "sort in descending order")
	str(&o.disable, []string{"disable"}, "", "comma-separated checks to skip: "+strings.Join(scanner.Checks, ","))
	str(&o.enable, []string{"enable"}, "", "comma-separated checks to run exclusively (all others are skipped)")
	str(&o.lang, []string{"lang"}, "auto", "report language: en, sv, or auto (from LC_ALL/LC_MESSAGES/LANG); JSON and CSV are always English")
	str(&o.krbRealm, []string{"krb-realm"}, "", "Kerberos realm for port-88 probes (default: derived from the host name)")
	str(&o.krbUser, []string{"krb-user"}, "", "Kerberos principal for probes (default: Administrator, then krbtgt)")
	str(&o.snmpCommunities, []string{"snmp-communities"}, "", "comma-separated SNMPv1/v2c communities to try (default \"public\")")
	str(&o.wgConfigFile, []string{"wg-config"}, "", "WireGuard client config (wg-quick format) for an authenticated handshake check")
	fs.IntVar(&o.crtshDays, "crtsh", 0, "search crt.sh (CT logs) for certificates issued for each target's domain in the last N days (sends the domain to crt.sh; 0 = off)")
	fs.BoolVar(&o.quic, "quic", false, "also check QUIC / HTTP/3 (UDP) on every TLS target on port 443")
	fs.BoolVar(&o.noAIA, "no-aia", false, "do not download missing intermediate certificates from AIA URLs")
	str(&o.resolver, []string{"resolver"}, "", "DNS resolver (host[:port]) for dnssec: targets (default: system resolver)")
	fs.IntVar(&o.sigWarn, "sig-expiry-warn", 3, "DNSSEC signature (RRSIG) expiry soft limit in days")
	fs.IntVar(&o.sigCrit, "sig-expiry-crit", 1, "DNSSEC signature (RRSIG) expiry hard limit in days")
	str(&o.cachePath, []string{"cache"}, certcache.DefaultPath(), "certificate cache file (records every certificate seen and reports changes)")
	fs.BoolVar(&o.noCache, "no-cache", false, "do not read or update the certificate cache")
	fs.Var(&o.cacheExclude, "cache-exclude", "never cache certificates matching PATTERN (stored in the cache; also drops matches); repeatable")
	fs.Var(&o.cacheUnexclude, "cache-unexclude", "remove an exclusion pattern; repeatable")
	fs.Var(&o.cacheDrop, "cache-drop", "drop cached certificates matching PATTERN; repeatable")
	fs.BoolVar(&o.cacheClear, "cache-clear", false, "drop every cached certificate (exclusions are kept)")
	fs.BoolVar(&o.cacheList, "cache-list", false, "list cached certificates and exclusions, then exit")
	fs.DurationVar(&o.timeout, "timeout", 8*time.Second, "per-connection timeout")
	fs.IntVar(&o.concurrency, "concurrency", 8, "endpoints scanned in parallel")
	fs.IntVar(&o.concurrency, "c", 8, "short for --concurrency")
	fs.IntVar(&o.concurrency, "threads", 8, "alias for --concurrency: number of parallel scanning workers")
	fs.IntVar(&o.concurrency, "t", 8, "short for --threads")
	fs.Var(&o.files, "file", "certificate/key file to analyse ('-' = stdin); repeatable")
	fs.Var(&o.files, "f", "short for --file")
	fs.Var(&o.targetFiles, "targets-file", "read targets from a file, one per line ('-' = stdin)")
	fs.Var(&o.targetFiles, "iL", "short for --targets-file")
	str(&o.format, []string{"format"}, "text", "output format: "+strings.Join(report.Formats, ", "))
	str(&o.out, []string{"out", "o"}, "", "write output to a file (format inferred from the extension if --format is not set)")
	fs.BoolVar(&o.noColor, "no-color", false, "disable ANSI colours")
	fs.BoolVar(&o.quiet, "quiet", false, "no progress on stderr")
	fs.BoolVar(&o.quiet, "q", false, "short for --quiet")
	fs.BoolVar(&o.verbose, "verbose", false, "log every probe step on stderr")
	fs.BoolVar(&o.verbose, "v", false, "short for --verbose")
	str(&o.failOn, []string{"fail-on"}, "", "exit with status 2 if any finding is at least this severe (critical|high|medium|low)")
	fs.BoolVar(&o.web, "web", false, "start the web GUI")
	str(&o.listen, []string{"listen"}, "127.0.0.1:8089", "web GUI listen address (host:port)")
	fs.IntVar(&o.port, "port", 0, "web GUI port (overrides the port of --listen)")
	fs.IntVar(&o.port, "web-port", 0, "alias for --port")
	str(&o.webUser, []string{"web-user"}, "", "web GUI basic-auth user")
	fs.IntVar(&o.maxEndpoints, "max-endpoints", 1024, "web GUI: largest scan (hosts × ports) one request may start; 0 = no limit")
	str(&o.webPass, []string{"web-pass"}, "", "web GUI basic-auth password (or env QCERTCHECKER_WEB_PASS)")
	fs.BoolVar(&o.showVersion, "version", false, "print the version")

	if err := fs.Parse(reorder(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if o.showVersion {
		fmt.Fprintln(stdout, version.String())
		return 0
	}
	formatSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "format" {
			formatSet = true
		}
	})
	if !formatSet && o.out != "" {
		if i := strings.LastIndex(o.out, "."); i >= 0 {
			switch ext := strings.ToLower(o.out[i+1:]); ext {
			case "json", "csv", "html", "pdf", "md":
				o.format = ext
			case "htm":
				o.format = "html"
			}
		}
	}
	if o.wgConfigFile != "" {
		b, err := os.ReadFile(o.wgConfigFile)
		if err == nil {
			o.wgConfig, err = wgscan.ParseConfig(string(b))
		}
		if err != nil {
			fmt.Fprintf(stderr, "--wg-config: %v\n", err)
			return 1
		}
	}
	if o.concurrency < 1 || o.concurrency > 1024 {
		fmt.Fprintf(stderr, "--threads/--concurrency must be between 1 and 1024\n")
		return 1
	}
	if o.expiryWarn < 1 || o.expiryCrit < 1 || o.expiryCrit > o.expiryWarn {
		fmt.Fprintf(stderr, "--expiry-crit (%d) must be ≥1 and not larger than --expiry-warn (%d)\n", o.expiryCrit, o.expiryWarn)
		return 1
	}
	disabled, err := checkList(o.enable, o.disable)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if o.sigWarn < 1 || o.sigCrit < 1 || o.sigCrit > o.sigWarn {
		fmt.Fprintf(stderr, "--sig-expiry-crit must be ≥1 and not larger than --sig-expiry-warn\n")
		return 1
	}
	if o.sortKey != "" && !contains(model.SortKeys, o.sortKey) {
		fmt.Fprintf(stderr, "invalid --sort %q (want %s)\n", o.sortKey, strings.Join(model.SortKeys, ", "))
		return 1
	}
	if o.port != 0 {
		if o.port < 1 || o.port > 65535 {
			fmt.Fprintf(stderr, "invalid --port %d\n", o.port)
			return 1
		}
		host, _, err := net.SplitHostPort(o.listen)
		if err != nil {
			host = o.listen
		}
		o.listen = net.JoinHostPort(host, strconv.Itoa(o.port))
	}
	if o.failOn != "" {
		if _, ok := model.ParseSeverity(o.failOn); !ok {
			fmt.Fprintf(stderr, "invalid --fail-on %q\n", o.failOn)
			return 1
		}
	}

	var cache *certcache.Store
	if !o.noCache {
		var err error
		if cache, err = certcache.Open(o.cachePath); err != nil {
			fmt.Fprintf(stderr, "error: %v (use --no-cache or --cache FILE)\n", err)
			return 1
		}
		admin := false
		for _, p := range o.cacheUnexclude {
			admin = true
			if !cache.RemoveExclude(p) {
				fmt.Fprintf(stderr, "cache: exclusion %q not found\n", p)
			}
		}
		for _, p := range o.cacheExclude {
			admin = true
			n := cache.AddExclude(p)
			fmt.Fprintf(stderr, "cache: excluding %q (%d cached certificate(s) dropped)\n", p, n)
		}
		for _, p := range o.cacheDrop {
			admin = true
			fmt.Fprintf(stderr, "cache: dropped %d certificate(s) matching %q\n", cache.Drop(p), p)
		}
		if o.cacheClear {
			admin = true
			fmt.Fprintf(stderr, "cache: cleared %d certificate(s)\n", cache.Clear())
		}
		if admin {
			if err := cache.Save(); err != nil {
				fmt.Fprintf(stderr, "error: saving cache: %v\n", err)
				return 1
			}
		}
		if o.cacheList {
			listCache(cache, stdout)
			return 0
		}
		if admin && !o.web && len(fs.Args()) == 0 && len(o.files) == 0 && len(o.targetFiles) == 0 {
			return 0
		}
	} else if o.cacheList || o.cacheClear || len(o.cacheDrop)+len(o.cacheExclude)+len(o.cacheUnexclude) > 0 {
		fmt.Fprintln(stderr, "cache options cannot be combined with --no-cache")
		return 1
	}

	if o.web {
		return runWeb(o, cache, disabled, stderr)
	}

	targets := fs.Args()
	for _, tf := range o.targetFiles {
		lines, err := readLines(tf, stdin)
		if err != nil {
			fmt.Fprintf(stderr, "targets file: %v\n", err)
			return 1
		}
		targets = append(targets, lines...)
	}
	if len(targets) == 0 && len(o.files) == 0 {
		fs.Usage()
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	result := &model.ScanResult{Tool: version.Name, Version: version.Version, Started: time.Now().UTC()}
	for _, f := range o.files {
		var data []byte
		var err error
		name := f
		if f == "-" {
			data, err = io.ReadAll(io.LimitReader(stdin, certfile.MaxSize+1))
			name = "stdin"
		} else {
			data, err = os.ReadFile(f)
		}
		if err != nil {
			result.Files = append(result.Files, model.FileResult{Name: name, Errors: []string{err.Error()}})
			continue
		}
		result.Files = append(result.Files, certfile.Analyze(name, data, certinfo.Options{ExpiryWarnDays: o.expiryWarn, ExpiryCritDays: o.expiryCrit, FetchAIA: !o.noAIA}))
	}

	if len(targets) > 0 {
		cfg := scanner.Config{Targets: targets, Ports: o.ports, Protocol: o.protocol, StartTLS: o.starttls,
			SNI: o.sni, Quick: o.quick, Safe: o.safe, Timeout: o.timeout, Concurrency: o.concurrency,
			ExpiryWarnDays: o.expiryWarn, ExpiryCritDays: o.expiryCrit, SigExpiryWarnDays: o.sigWarn, SigExpiryCritDays: o.sigCrit,
			Disable: disabled, Resolver: o.resolver, NoAIA: o.noAIA, KrbRealm: o.krbRealm, KrbUser: o.krbUser, SNMPCommunities: splitList(o.snmpCommunities), WireGuard: o.wgConfig, QUIC: o.quic, CrtshDays: o.crtshDays}
		if o.starttls != "auto" && o.starttls != "none" && !tlsscan.ValidStartTLS(o.starttls) {
			fmt.Fprintf(stderr, "invalid --starttls %q\n", o.starttls)
			return 1
		}
		prog := progress(o, stderr)
		res, err := scanner.Run(ctx, cfg, prog)
		if res == nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if err != nil && !o.quiet {
			fmt.Fprintf(stderr, "scan interrupted: %v\n", err)
		}
		result.Services = res.Services
		result.Targets = res.Targets
		result.Mail = res.Mail
	}
	if o.sortKey != "" || o.desc {
		key := o.sortKey
		if key == "" {
			key = "host"
		}
		model.SortServices(result.Services, key, o.desc)
	}
	if cache != nil {
		cache.Apply(result, time.Now())
		if err := cache.Save(); err != nil {
			fmt.Fprintf(stderr, "warning: certificate cache not saved: %v\n", err)
		}
	}
	result.Finished = time.Now().UTC()
	result.Finalize()

	var w io.Writer = stdout
	color := !o.noColor && o.out == "" && isTerminal(stdout) && os.Getenv("NO_COLOR") == ""
	if o.out != "" {
		f, err := os.Create(o.out)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		defer f.Close()
		w = f
	}
	lang := o.lang
	if lang == "auto" {
		lang = ""
		for _, e := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
			if v := os.Getenv(e); v != "" {
				lang = v
				break
			}
		}
	}
	if err := report.WriteLang(w, result, o.format, color, i18n.Normalize(lang)); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if o.out != "" && !o.quiet {
		fmt.Fprintf(stderr, "report written to %s\n", o.out)
	}
	if o.failOn != "" {
		lim, _ := model.ParseSeverity(o.failOn)
		for _, f := range result.AllFindings() {
			if f.Severity.Rank() >= lim.Rank() && f.Severity != model.SevOK {
				return 2
			}
		}
	}
	return 0
}

// reorder moves flags after positional targets in front of them, so
// "qcertchecker example.com -p 443" works like most CLIs.
func reorder(args []string) []string {
	var flags, pos []string
	valueFlags := map[string]bool{"crtsh": true, "wg-config": true, "max-endpoints": true, "snmp-communities": true, "krb-realm": true, "krb-user": true, "lang": true, "disable": true, "enable": true, "resolver": true, "sig-expiry-warn": true, "sig-expiry-crit": true, "cache": true, "cache-exclude": true, "cache-unexclude": true, "cache-drop": true, "threads": true, "t": true, "port": true, "web-port": true, "expiry-warn": true, "expiry-crit": true, "sort": true, "ports": true, "p": true, "protocol": true, "starttls": true, "sni": true, "timeout": true,
		"concurrency": true, "c": true, "file": true, "f": true, "targets-file": true, "iL": true, "format": true, "out": true,
		"o": true, "fail-on": true, "listen": true, "web-user": true, "web-pass": true}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func readLines(path string, stdin io.Reader) ([]string, error) {
	var r io.Reader = stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out, sc.Err()
}

func progress(o options, stderr io.Writer) scanner.Progress {
	if o.quiet {
		return scanner.Progress{}
	}
	var mu sync.Mutex
	total, done := 0, 0
	tty := isTerminal(stderr)
	p := scanner.Progress{
		OnStart: func(n int) { total = n },
		OnDone: func(r model.ServiceResult) {
			mu.Lock()
			defer mu.Unlock()
			done++
			status := r.Grade
			if r.Error != "" && status == "" {
				status = r.Protocol + ": " + r.Error
			}
			line := fmt.Sprintf("[%d/%d] %s:%d %s %s", done, total, r.Host, r.Port, r.Protocol, status)
			if tty && !o.verbose {
				fmt.Fprintf(stderr, "\r\x1b[K%s", line)
				if done == total {
					fmt.Fprintln(stderr)
				}
			} else {
				fmt.Fprintln(stderr, line)
			}
		},
	}
	if o.verbose {
		p.OnLog = func(l string) {
			mu.Lock()
			fmt.Fprintln(stderr, "  "+l)
			mu.Unlock()
		}
	}
	return p
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func runWeb(o options, cache *certcache.Store, disabled []string, stderr io.Writer) int {
	s := web.NewServer()
	if o.maxEndpoints < 0 {
		fmt.Fprintln(stderr, "--max-endpoints must be 0 (no limit) or positive")
		return 2
	}
	s.MaxTargets = o.maxEndpoints
	s.Cache = cache
	s.ScanConfig.Disable = disabled
	s.ScanConfig.Resolver = o.resolver
	s.ScanConfig.NoAIA = o.noAIA
	s.ScanConfig.KrbRealm, s.ScanConfig.KrbUser = o.krbRealm, o.krbUser
	s.ScanConfig.SNMPCommunities = splitList(o.snmpCommunities)
	s.ScanConfig.WireGuard, s.ScanConfig.QUIC = o.wgConfig, o.quic
	s.ScanConfig.CrtshDays = o.crtshDays
	s.ScanConfig.Concurrency = o.concurrency
	s.ScanConfig.Safe = o.safe
	pass := o.webPass
	if pass == "" {
		pass = os.Getenv("QCERTCHECKER_WEB_PASS")
	}
	if o.webUser != "" || pass != "" {
		s.SetAuth(o.webUser, pass)
	}
	host, _, _ := net.SplitHostPort(o.listen)
	if ip := net.ParseIP(host); (host == "" || (ip != nil && !ip.IsLoopback())) && pass == "" {
		fmt.Fprintln(stderr, "warning: the web GUI is reachable from the network without authentication; anyone who can reach it can make this host scan arbitrary targets. Consider --web-user/--web-pass.")
	}
	srv := &http.Server{Addr: o.listen, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	fmt.Fprintf(stderr, "%s web GUI on http://%s/\n", version.String(), o.listen)
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func listCache(c *certcache.Store, w io.Writer) {
	fmt.Fprintf(w, "certificate cache: %s\n", c.Path())
	if ex := c.Excludes(); len(ex) > 0 {
		fmt.Fprintf(w, "exclusions: %s\n", strings.Join(ex, ", "))
	}
	entries := c.Entries()
	fmt.Fprintf(w, "%d cached certificate(s)\n", len(entries))
	for _, e := range entries {
		exp := "-"
		if !e.NotAfter.IsZero() {
			exp = e.NotAfter.Format("2006-01-02")
		}
		fmt.Fprintf(w, "  %-44s %-16s exp %s  seen %s..%s  changes %d\n    %s\n    %s\n", e.Key, strings.TrimSpace(e.KeyAlgorithm+" "+strconv.Itoa(e.KeyBits)),
			exp, e.FirstSeen.Format("2006-01-02"), e.LastSeen.Format("2006-01-02"), len(e.History), e.Subject, e.FingerprintSHA256)
	}
}

// checkList validates --enable/--disable and returns the disabled checks.
func checkList(enable, disable string) ([]string, error) {
	split := func(s string) ([]string, error) {
		var out []string
		for _, x := range strings.Split(s, ",") {
			x = strings.ToLower(strings.TrimSpace(x))
			if x == "" {
				continue
			}
			if !contains(scanner.Checks, x) {
				return nil, fmt.Errorf("unknown check %q (want %s)", x, strings.Join(scanner.Checks, ", "))
			}
			out = append(out, x)
		}
		return out, nil
	}
	dis, err := split(disable)
	if err != nil {
		return nil, err
	}
	en, err := split(enable)
	if err != nil {
		return nil, err
	}
	if len(en) > 0 {
		for _, c := range scanner.Checks {
			if !contains(en, c) && !contains(dis, c) {
				dis = append(dis, c)
			}
		}
	}
	return dis, nil
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}
