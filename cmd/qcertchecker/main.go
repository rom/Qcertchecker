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
	"strings"
	"sync"
	"time"

	"github.com/rom/qcertchecker/internal/certfile"
	"github.com/rom/qcertchecker/internal/certinfo"
	"github.com/rom/qcertchecker/internal/model"
	"github.com/rom/qcertchecker/internal/report"
	"github.com/rom/qcertchecker/internal/scanner"
	"github.com/rom/qcertchecker/internal/tlsscan"
	"github.com/rom/qcertchecker/internal/version"
	"github.com/rom/qcertchecker/internal/web"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

type options struct {
	ports, protocol, starttls, sni string
	quick                          bool
	timeout                        time.Duration
	concurrency                    int
	files, targetFiles             multiFlag
	format, out                    string
	noColor, quiet, verbose        bool
	failOn                         string
	web                            bool
	listen, webUser, webPass       string
	showVersion                    bool
}

const usageText = `qcertchecker — TLS & SSH crypto inspector, certificate analyser, post-quantum readiness

Usage:
  qcertchecker [flags] TARGET...          scan services
  qcertchecker -f cert.pem [-f key.pub]   analyse certificate / key files
  qcertchecker --web                      start the web GUI

Targets: host, host:port, [v6]:port, ssh://host, https://host, smtp://host:587,
         10.0.0.0/28, 10.0.0.1-20, 10.0.0.*  (ports default to 22,443)

Examples:
  qcertchecker example.com
  qcertchecker -p 443,8443 --format html -o report.html example.com
  qcertchecker ssh://git.example.org mail.example.org:587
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
	str(&o.ports, []string{"ports", "p"}, "", "ports: 443,22 / 8000-8010 / 'common' (default 22,443 unless the target has a port)")
	str(&o.protocol, []string{"protocol"}, "auto", "auto | tls | ssh")
	str(&o.starttls, []string{"starttls"}, "auto", "auto | none | "+strings.Join(tlsscan.StartTLSProtocols, " | "))
	str(&o.sni, []string{"sni"}, "", "override the TLS server name (SNI) sent")
	fs.BoolVar(&o.quick, "quick", false, "skip per-suite enumeration (protocols, groups and certificates only)")
	fs.DurationVar(&o.timeout, "timeout", 8*time.Second, "per-connection timeout")
	fs.IntVar(&o.concurrency, "concurrency", 8, "endpoints scanned in parallel")
	fs.IntVar(&o.concurrency, "c", 8, "short for --concurrency")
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
	str(&o.listen, []string{"listen"}, "127.0.0.1:8089", "web GUI listen address")
	str(&o.webUser, []string{"web-user"}, "", "web GUI basic-auth user")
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
	if o.failOn != "" {
		if _, ok := model.ParseSeverity(o.failOn); !ok {
			fmt.Fprintf(stderr, "invalid --fail-on %q\n", o.failOn)
			return 1
		}
	}

	if o.web {
		return runWeb(o, stderr)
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
		result.Files = append(result.Files, certfile.Analyze(name, data, certinfo.Options{}))
	}

	if len(targets) > 0 {
		cfg := scanner.Config{Targets: targets, Ports: o.ports, Protocol: o.protocol, StartTLS: o.starttls,
			SNI: o.sni, Quick: o.quick, Timeout: o.timeout, Concurrency: o.concurrency}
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
	}
	result.Finished = time.Now().UTC()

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
	if err := report.Write(w, result, o.format, color); err != nil {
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
	valueFlags := map[string]bool{"ports": true, "p": true, "protocol": true, "starttls": true, "sni": true, "timeout": true,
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

func runWeb(o options, stderr io.Writer) int {
	s := web.NewServer()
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
