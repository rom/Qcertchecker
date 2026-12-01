// Package scanner orchestrates a run: it expands targets and ports, detects
// whether each endpoint speaks TLS, STARTTLS or SSH, runs the matching
// prober concurrently and assesses the results.
package scanner

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rom/qcertchecker/internal/dnsscan"
	"github.com/rom/qcertchecker/internal/ikescan"
	"github.com/rom/qcertchecker/internal/ipmiscan"
	"github.com/rom/qcertchecker/internal/krbscan"
	"github.com/rom/qcertchecker/internal/ldapscan"
	"github.com/rom/qcertchecker/internal/model"
	"github.com/rom/qcertchecker/internal/mongoscan"
	"github.com/rom/qcertchecker/internal/mssqlscan"
	"github.com/rom/qcertchecker/internal/ntsscan"
	"github.com/rom/qcertchecker/internal/ovpnscan"
	"github.com/rom/qcertchecker/internal/portspec"
	"github.com/rom/qcertchecker/internal/quicscan"
	"github.com/rom/qcertchecker/internal/radsecscan"
	"github.com/rom/qcertchecker/internal/rdpscan"
	"github.com/rom/qcertchecker/internal/redisscan"
	"github.com/rom/qcertchecker/internal/smbscan"
	"github.com/rom/qcertchecker/internal/snmpscan"
	"github.com/rom/qcertchecker/internal/sshscan"
	"github.com/rom/qcertchecker/internal/target"
	"github.com/rom/qcertchecker/internal/tlsreg"
	"github.com/rom/qcertchecker/internal/tlsscan"
	"github.com/rom/qcertchecker/internal/version"
	"github.com/rom/qcertchecker/internal/vncscan"
	"github.com/rom/qcertchecker/internal/wgscan"
)

// Config describes a scan.
type Config struct {
	Targets []string
	// Ports is a port spec ("443,22", "8000-8010", "common"); empty means
	// portspec.DefaultPorts unless a target carries its own port.
	Ports string
	// Protocol forces "tls" or "ssh"; "" or "auto" detects.
	Protocol string
	// StartTLS forces a dialect, "none" disables, "" / "auto" infers from port.
	StartTLS string
	SNI      string
	Quick    bool
	// Safe skips intrusive vulnerability probes (Heartbleed, CCS, ROBOT).
	Safe bool
	// ExpiryWarnDays / ExpiryCritDays are the soft and hard certificate
	// expiry limits (defaults 30 and 7 days).
	ExpiryWarnDays, ExpiryCritDays int
	// SigExpiryWarnDays / SigExpiryCritDays are the limits for DNSSEC
	// signatures (RRSIG), which are re-signed far more often (defaults 3
	// and 1 days).
	SigExpiryWarnDays, SigExpiryCritDays int
	// Disable lists check families to skip: tls, ssh, rdp, ike, dns, mail.
	Disable []string
	// Resolver (host[:port]) is used for DNSSEC zone checks; default is
	// the system resolver.
	Resolver string
	// NoAIA disables fetching missing intermediates from AIA URLs.
	NoAIA bool
	// KrbRealm / KrbUser select the realm and principal for Kerberos
	// probes (defaults: derived from the host name; Administrator, krbtgt).
	KrbRealm, KrbUser string
	// SNMPCommunities are tried for SNMPv1/v2c read access (default "public").
	SNMPCommunities []string
	// WireGuard is an optional client configuration for authenticated
	// WireGuard handshakes.
	WireGuard *wgscan.Config
	// QUIC adds a QUIC (HTTP/3, UDP) check for every TLS target on port 443.
	QUIC bool
	// CrtshDays > 0 searches crt.sh for certificates issued for the
	// target's domain in the last CrtshDays days (opt-in: it sends the
	// domain name to crt.sh).
	CrtshDays   int
	Timeout     time.Duration
	Concurrency int
	MaxHosts    int
	// Now overrides the clock for certificate checks (tests).
	Now time.Time
	// Dial overrides the network dialer (tests).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Job is one endpoint to scan.
type Job struct {
	Input string
	Host  string
	Port  int
	// Proto/StartTLS hints derived from the target spec.
	Proto string
	// Resolver for dnssec: targets ("dnssec:zone@resolver").
	Resolver string
	// Realm for kerberos://REALM@host targets.
	Realm string
}

// Checks lists the check families that can be enabled or disabled.
var Checks = []string{"tls", "ssh", "rdp", "ike", "dns", "smb", "kerberos", "snmp", "openvpn", "wireguard", "quic", "nts", "ipmi", "vnc", "ldap", "mssql", "radsec", "mongodb", "redis", "caa", "dane", "ocsp", "crl", "ct", "mail"}

func (c Config) enabled(check string) bool {
	for _, d := range c.Disable {
		if strings.EqualFold(strings.TrimSpace(d), check) {
			return false
		}
	}
	return true
}

// Progress receives events while scanning.
type Progress struct {
	OnStart func(total int)
	OnLog   func(line string)
	OnDone  func(r model.ServiceResult)
}

// Plan expands the configuration into jobs.
func Plan(cfg Config) ([]Job, error) {
	var defPorts []int
	switch strings.ToLower(strings.TrimSpace(cfg.Ports)) {
	case "":
		defPorts = portspec.DefaultPorts
	case "common":
		defPorts = portspec.CommonPorts
	case "tls":
		defPorts = portspec.TLSPorts()
	case "all":
		defPorts = portspec.AllPorts()
	default:
		p, err := portspec.Parse(cfg.Ports)
		if err != nil {
			return nil, err
		}
		defPorts = p
	}
	var jobs []Job
	seen := map[string]bool{}
	for _, raw := range cfg.Targets {
		for _, spec := range splitTargets(raw) {
			if zone, resolver, ok := dnssecZone(spec); ok {
				k := "dnssec|" + zone
				if !seen[k] {
					seen[k] = true
					jobs = append(jobs, Job{Input: spec, Host: zone, Port: 53, Proto: "dnssec", Resolver: resolver})
				}
				continue
			}
			if host, realm, port, proto, ok := schemeTarget(spec); ok {
				k := host + "|" + strconv.Itoa(port)
				if proto == "quic" {
					k += "|quic"
				}
				if !seen[k] {
					seen[k] = true
					jobs = append(jobs, Job{Input: spec, Host: host, Port: port, Proto: proto, Realm: realm})
				}
				continue
			}
			if host, ok := ikeHost(spec); ok {
				for _, p := range []int{500, 4500} {
					k := host + "|" + strconv.Itoa(p)
					if !seen[k] {
						seen[k] = true
						jobs = append(jobs, Job{Input: spec, Host: host, Port: p, Proto: "ike"})
					}
				}
				continue
			}
			if dom, ok := mxDomain(spec); ok {
				mxs, err := lookupMX(dom)
				if err != nil {
					return nil, fmt.Errorf("target %q: %w", spec, err)
				}
				for _, mx := range mxs {
					k := mx + "|25"
					if !seen[k] {
						seen[k] = true
						jobs = append(jobs, Job{Input: spec, Host: mx, Port: 25, Proto: "tls"})
					}
				}
				continue
			}
			host, ports, proto, err := parseHostPort(spec)
			if err != nil {
				return nil, err
			}
			eps, err := target.Expand(host, target.ExpandOptions{MaxHosts: cfg.MaxHosts})
			if err != nil {
				return nil, fmt.Errorf("target %q: %w", spec, err)
			}
			for _, ep := range eps {
				ps := ports
				if len(ep.Ports) > 0 {
					ps = ep.Ports
				}
				if len(ps) == 0 {
					ps = defPorts
					if ep.Scheme == "https" {
						ps = []int{443}
					}
				}
				pr := proto
				if ep.Scheme == "ssh" || ep.Scheme == "sftp" {
					pr = "ssh"
				}
				for _, p := range ps {
					k := ep.Host + "|" + strconv.Itoa(p)
					if seen[k] {
						continue
					}
					seen[k] = true
					jobs = append(jobs, Job{Input: spec, Host: ep.Host, Port: p, Proto: pr})
					if cfg.QUIC && p == 443 && (pr == "" || pr == "auto" || pr == "tls") && !seen[k+"|quic"] {
						seen[k+"|quic"] = true
						jobs = append(jobs, Job{Input: spec, Host: ep.Host, Port: p, Proto: "quic"})
					}
				}
			}
		}
	}
	if len(jobs) == 0 {
		return nil, fmt.Errorf("no targets")
	}
	return jobs, nil
}

func splitTargets(s string) []string {
	f := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t' })
	var out []string
	for _, x := range f {
		if x = strings.TrimSpace(x); x != "" && !strings.HasPrefix(x, "#") {
			out = append(out, x)
		}
	}
	return out
}

// parseHostPort accepts host, host:port, [v6]:port, scheme://host[:port]
// and leaves ranges/CIDRs for target.Expand.
func parseHostPort(spec string) (string, []int, string, error) {
	if strings.Contains(spec, "://") {
		scheme := strings.ToLower(spec[:strings.Index(spec, "://")])
		proto := ""
		def := 0
		switch scheme {
		case "ssh", "sftp":
			proto, def = "ssh", 22
		case "https":
			def = 443
		case "smtps":
			def = 465
		case "imaps":
			def = 993
		case "pop3s":
			def = 995
		case "ldaps":
			def = 636
		case "smtp":
			def = 25
		}
		rest := spec[strings.Index(spec, "://")+3:]
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			rest = rest[:i]
		}
		if i := strings.LastIndex(rest, "@"); i >= 0 {
			rest = rest[i+1:]
		}
		h, p, _, err := parseHostPort(rest)
		if err != nil {
			return "", nil, "", err
		}
		if len(p) == 0 && def != 0 {
			p = []int{def}
		}
		return h, p, proto, nil
	}
	if strings.HasPrefix(spec, "[") {
		end := strings.Index(spec, "]")
		if end < 0 {
			return "", nil, "", fmt.Errorf("bad IPv6 target %q", spec)
		}
		host := spec[1:end]
		if rest := spec[end+1:]; strings.HasPrefix(rest, ":") {
			p, err := portspec.Parse(rest[1:])
			return host, p, "", err
		}
		return host, nil, "", nil
	}
	if strings.Count(spec, ":") == 1 && !strings.Contains(spec, "/") {
		i := strings.LastIndex(spec, ":")
		p, err := portspec.Parse(spec[i+1:])
		if err != nil {
			return "", nil, "", fmt.Errorf("target %q: %w", spec, err)
		}
		return spec[:i], p, "", nil
	}
	return spec, nil, "", nil
}

// Run executes the scan. Results are returned in job order.
func Run(ctx context.Context, cfg Config, prog Progress) (*model.ScanResult, error) {
	jobs, err := Plan(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 8
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 8 * time.Second
	}
	res := &model.ScanResult{Tool: version.Name, Version: version.Version, Started: time.Now().UTC(), Targets: cfg.Targets}
	if prog.OnStart != nil {
		prog.OnStart(len(jobs))
	}
	var mailWG sync.WaitGroup
	for _, raw := range cfg.Targets {
		for _, spec := range splitTargets(raw) {
			if dom, ok := mxDomain(spec); ok && cfg.enabled("mail") {
				i := len(res.Mail)
				res.Mail = append(res.Mail, model.MailPolicy{Domain: dom})
				mailWG.Add(1)
				go func() {
					defer mailWG.Done()
					res.Mail[i] = CheckMailPolicy(ctx, dom, cfg.Timeout)
				}()
			}
		}
	}
	out := make([]model.ServiceResult, len(jobs))
	sem := make(chan struct{}, cfg.Concurrency)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func(i int, j Job) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				out[i] = model.ServiceResult{Target: j.Input, Host: j.Host, Port: j.Port, Protocol: "unknown", Error: "cancelled"}
				return
			}
			defer func() { <-sem }()
			out[i] = ScanOne(ctx, cfg, j, prog.OnLog)
			if prog.OnDone != nil {
				prog.OnDone(out[i])
			}
		}(i, j)
	}
	wg.Wait()
	mailWG.Wait()
	res.Services = out
	res.Finished = time.Now().UTC()
	res.Finalize()
	return res, ctx.Err()
}

// ScanOne scans a single endpoint.
func ScanOne(ctx context.Context, cfg Config, j Job, logf func(string)) (r model.ServiceResult) {
	start := time.Now()
	r = model.ServiceResult{Target: j.Input, Host: j.Host, Port: j.Port, Started: start.UTC(), Service: portspec.Service[j.Port]}
	hp := net.JoinHostPort(j.Host, strconv.Itoa(j.Port))
	log := func(s string) {
		if logf != nil {
			logf(hp + " " + s)
		}
	}
	defer func() { r.Duration = time.Since(start).Round(time.Millisecond).String() }()

	if j.Proto == "dnssec" {
		r.Protocol, r.Service = "dnssec", "DNSSEC zone"
		if !cfg.enabled("dns") {
			r.Error = "DNS/DNSSEC checks disabled"
			return r
		}
		resolver := j.Resolver
		if resolver == "" {
			resolver = cfg.Resolver
		}
		if resolver != "" && !strings.Contains(resolver, "]:") && strings.Count(resolver, ":") != 1 {
			resolver = net.JoinHostPort(strings.Trim(resolver, "[]"), "53")
		}
		log("DNSSEC zone check")
		res, err := dnsscan.CheckZone(ctx, j.Host, dnsscan.Options{Timeout: cfg.Timeout, Resolver: resolver, Now: cfg.Now, Dial: cfg.Dial})
		if err != nil {
			r.Error = err.Error()
			log("error: " + err.Error())
			return r
		}
		r.DNS = res
		AssessDNSSEC(&r, cfg)
		log("done, grade " + r.Grade)
		return r
	}

	// Resolve once so every probe hits the same address.
	ip := ""
	if net.ParseIP(j.Host) == nil && cfg.Dial == nil {
		rctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
		addrs, err := net.DefaultResolver.LookupHost(rctx, j.Host)
		cancel()
		if err != nil {
			r.Protocol, r.Error = "unknown", "DNS: "+err.Error()
			log(r.Error)
			return r
		}
		ip = addrs[0]
		r.IP = ip
	} else if net.ParseIP(j.Host) != nil {
		r.IP = j.Host
	}
	dialHost := j.Host
	if ip != "" {
		dialHost = ip
	}

	proto := strings.ToLower(cfg.Protocol)
	if j.Proto != "" {
		proto = j.Proto
	}
	starttls := strings.ToLower(cfg.StartTLS)
	switch starttls {
	case "", "auto":
		starttls = tlsscan.DefaultStartTLS[j.Port]
	case "none":
		starttls = ""
	}
	if proto == "" || proto == "auto" {
		switch {
		case j.Port == 22 || j.Port == 2222:
			proto = "ssh"
		case j.Port == 500 || j.Port == 4500:
			proto = "ike"
		case j.Port == 53:
			proto = "dns"
		case j.Port == 445 || j.Port == 139:
			proto = "smb"
		case j.Port == 88:
			proto = "kerberos"
		case j.Port == 161:
			proto = "snmp"
		case j.Port == 1194:
			proto = "openvpn"
		case j.Port == 51820:
			proto = "wireguard"
		case j.Port == 4460:
			proto = "nts"
		case j.Port == 623:
			proto = "ipmi"
		case j.Port >= 5900 && j.Port <= 5903:
			proto = "vnc"
		case j.Port == 1433:
			proto = "mssql"
		case j.Port >= 27017 && j.Port <= 27019:
			proto = "mongodb"
		case j.Port == 6379 || j.Port == 6380:
			proto = "redis"
		case starttls != "":
			proto = "tls"
		default:
			p, st, err := detect(ctx, cfg, net.JoinHostPort(dialHost, strconv.Itoa(j.Port)))
			if err != nil {
				r.Protocol, r.Error = "closed", err.Error()
				log("unreachable: " + err.Error())
				return r
			}
			proto = p
			if st != "" {
				starttls = st
			}
		}
	}
	family := proto
	if strings.HasPrefix(proto, "openvpn") {
		family = "openvpn"
	}
	if starttls == "rdp" {
		family = "rdp"
	}
	if !cfg.enabled(family) {
		r.Protocol, r.Error = family, family+" checks disabled"
		log(r.Error)
		return r
	}
	if certBearing(proto) {
		dnsRecordChecks(ctx, cfg, j, &r, log)
		defer func() {
			if r.TLS == nil || len(r.TLS.Chains) == 0 {
				r.CAA, r.DANE = nil, nil // only meaningful next to a certificate
			}
		}()
	}
	switch proto {
	case "ike":
		r.Protocol = "ike"
		log(fmt.Sprintf("IKE probe (UDP %d)", j.Port))
		res, err := ikescan.Scan(ctx, dialHost, j.Port, ikescan.Options{Timeout: cfg.Timeout, Quick: cfg.Quick, Dial: cfg.Dial})
		if err != nil {
			r.Error = err.Error()
			log("error: " + err.Error())
			return r
		}
		r.IKE = res
		AssessIKE(&r)
		log("done, grade " + r.Grade)
		return r
	case "snmp":
		r.Protocol = "snmp"
		log("SNMP probes")
		res, err := snmpscan.Scan(ctx, dialHost, j.Port, snmpscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial, Communities: cfg.SNMPCommunities})
		if err != nil {
			r.Error = err.Error()
			log("error: " + err.Error())
			return r
		}
		r.SNMP = res
		AssessSNMP(&r)
		log("done, grade " + r.Grade)
		return r
	case "wireguard":
		r.Protocol, r.Service = "wireguard", "wireguard (UDP)"
		log("WireGuard handshake probe")
		res, err := wgscan.Scan(ctx, dialHost, j.Port, wgscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial, Config: cfg.WireGuard})
		if err != nil {
			r.Error = err.Error()
			return r
		}
		if res.State == "closed" {
			r.Protocol, r.Error = "closed", "UDP port closed (ICMP port unreachable)"
			return r
		}
		r.WireGuard = res
		AssessWireGuard(&r)
		log("done, grade " + r.Grade)
		return r
	case "quic":
		return scanQUIC(ctx, cfg, j, r, dialHost, ip, log)
	case "nts":
		return scanNTS(ctx, cfg, j, r, dialHost, ip, log)
	case "mssql":
		return scanMSSQL(ctx, cfg, j, r, dialHost, ip, log)
	case "mongodb", "redis":
		return scanDatabase(ctx, cfg, j, r, dialHost, ip, proto, log)
	case "radsec":
		return scanRadSec(ctx, cfg, j, r, dialHost, ip, log)
	case "vnc":
		r.Protocol, r.Service = "vnc", "vnc"
		log("VNC security types")
		res, err := vncscan.Scan(ctx, dialHost, j.Port, vncscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial})
		if err != nil {
			r.Error = err.Error()
			if isConnErr(err) {
				r.Protocol = "closed"
			}
			return r
		}
		r.VNC = res
		AssessVNC(&r)
		log("done, grade " + r.Grade)
		return r
	case "ipmi":
		r.Protocol, r.Service = "ipmi", "ipmi (UDP)"
		log("IPMI Get Channel Authentication Capabilities")
		res, err := ipmiscan.Scan(ctx, dialHost, j.Port, ipmiscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial})
		if err != nil {
			r.Error = err.Error()
			if strings.Contains(err.Error(), "closed") {
				r.Protocol = "closed"
			}
			return r
		}
		r.IPMI = res
		AssessIPMI(&r)
		log("done, grade " + r.Grade)
		return r
	case "openvpn", "openvpn-udp", "openvpn-tcp":
		return scanOpenVPN(ctx, cfg, j, r, dialHost, ip, proto, log)
	case "smb":
		r.Protocol = "smb"
		log("SMB negotiation")
		res, err := smbscan.Scan(ctx, dialHost, j.Port, smbscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial})
		if err != nil {
			r.Error = err.Error()
			if isConnErr(err) {
				r.Protocol = "closed"
			}
			log("error: " + err.Error())
			return r
		}
		r.SMB = res
		AssessSMB(&r)
		log("done, grade " + r.Grade)
		return r
	case "kerberos":
		r.Protocol = "kerberos"
		realm := j.Realm
		if realm == "" {
			realm = cfg.KrbRealm
		}
		log("Kerberos AS-REQ probes")
		res, err := krbscan.Scan(ctx, dialHost, j.Port, krbscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial, Realm: realmFor(realm, j.Host), Principal: cfg.KrbUser, Now: cfg.Now})
		if err != nil {
			r.Error = err.Error()
			if isConnErr(err) {
				r.Protocol = "closed"
			}
			log("error: " + err.Error())
			return r
		}
		r.KRB = res
		AssessKerberos(&r)
		log("done, grade " + r.Grade)
		return r
	case "dns":
		r.Protocol = "dns"
		log("DNS server checks")
		res, err := dnsscan.CheckServer(ctx, dialHost, j.Port, dnsscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial})
		if err != nil {
			r.Error = err.Error()
			r.Protocol = "closed"
			log("error: " + err.Error())
			return r
		}
		r.DNS = res
		AssessDNSServer(&r)
		log("done, grade " + r.Grade)
		return r
	case "ssh":
		r.Protocol = "ssh"
		log("SSH scan")
		res, err := sshscan.Scan(ctx, dialHost, j.Port, sshscan.Options{Timeout: cfg.Timeout, Now: cfg.Now, Log: log, Dial: cfg.Dial,
			ExpiryWarnDays: cfg.ExpiryWarnDays, ExpiryCritDays: cfg.ExpiryCritDays})
		r.SSH = res
		if err != nil {
			r.Error = err.Error()
			if res == nil {
				r.Protocol = "unknown"
				if isConnErr(err) {
					r.Protocol = "closed"
				}
				log("error: " + err.Error())
				return r
			}
		}
		AssessSSH(&r)
		log("done, grade " + r.Grade)
		return r
	}
	if starttls == "rdp" {
		log("RDP security negotiation")
		rr, err := rdpscan.Scan(ctx, dialHost, j.Port, rdpscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial})
		if err != nil {
			r.Protocol, r.Error = "closed", err.Error()
			if !isConnErr(err) {
				r.Protocol = "unknown"
			}
			log("error: " + err.Error())
			return r
		}
		r.RDP = rr
		if !rdpscan.TLSCapable(rr) || !cfg.enabled("tls") {
			r.Protocol = "rdp"
			AssessRDPOnly(&r)
			return r
		}
	}
	r.Protocol = "tls"
	if r.RDP != nil {
		r.Protocol = "rdp"
	}
	if starttls != "" {
		log("TLS scan via STARTTLS " + starttls)
	} else {
		log("TLS scan")
	}
	if j.Port == 2083 && starttls == "" && cfg.enabled("radsec") {
		// cPanel also uses 2083: treat it as RadSec only if it behaves
		// like one (client certificate requested or RADIUS/1.1).
		if rr := radsecProbe(ctx, cfg, j, dialHost, log); rr != nil && (rr.ClientCertRequested || rr.RADIUS11) {
			return scanRadSecWith(ctx, cfg, j, r, dialHost, ip, rr, log)
		}
	}
	ldapPort := starttls == "ldap" || j.Port == 636 || j.Port == 3269
	if ldapPort && cfg.enabled("ldap") {
		log("LDAP root DSE and anonymous bind")
		sni := cfg.SNI
		if sni == "" && net.ParseIP(j.Host) == nil {
			sni = j.Host
		}
		lr, err := ldapscan.Scan(ctx, dialHost, j.Port, ldapscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial, TLS: starttls == "", SNI: sni})
		if err == nil {
			r.LDAP = lr
		} else {
			log("LDAP: " + err.Error())
		}
		if starttls == "ldap" && r.LDAP != nil && r.LDAP.RootDSE && !r.LDAP.StartTLS {
			// The root DSE does not list the StartTLS extension: skip the
			// TLS probes, which would only time out.
			r.Protocol = "ldap"
			AssessLDAPOnly(&r)
			log("done, grade " + r.Grade)
			return r
		}
	}
	httpsPort := strings.Contains(portspec.Service[j.Port], "https") || j.Port == 443
	sc := tlsscan.New(j.Host, ip, j.Port, tlsscan.Options{OCSP: cfg.enabled("ocsp"), CRL: cfg.enabled("crl"), CT: cfg.enabled("ct"), CrtshDays: cfg.CrtshDays, SNI: cfg.SNI, StartTLS: starttls, Timeout: cfg.Timeout, Quick: cfg.Quick,
		Safe: cfg.Safe, ProbeHTTP: httpsPort, FetchAIA: !cfg.NoAIA, ExpiryWarnDays: cfg.ExpiryWarnDays, ExpiryCritDays: cfg.ExpiryCritDays,
		Now: cfg.Now, Log: log, Dial: cfg.Dial})
	res, err := sc.Scan(ctx)
	if err != nil {
		r.Error = err.Error()
		if (res == nil || len(res.CipherSuites) == 0 && len(res.Chains) == 0) && r.LDAP != nil {
			// LDAP answered but TLS failed (typically no StartTLS).
			r.Protocol = "ldap"
			AssessLDAPOnly(&r)
			log("done, grade " + r.Grade)
			return r
		}
		if res == nil || len(res.CipherSuites) == 0 && len(res.Chains) == 0 {
			if isConnErr(err) {
				r.Protocol = "closed"
			} else {
				r.Protocol = "unknown"
			}
			r.TLS = nil
			log("error: " + err.Error())
			return r
		}
	}
	tlsscan.SortSuites(res.CipherSuites)
	r.TLS = res
	if r.RDP != nil {
		r.Protocol = "rdp"
	}
	AssessTLS(&r)
	log(fmt.Sprintf("done, grade %s (%d connections)", r.Grade, sc.Connections()))
	return r
}

func isConnErr(err error) bool {
	s := err.Error()
	return strings.Contains(s, "connect") || strings.Contains(s, "refused") || strings.Contains(s, "timeout") || strings.Contains(s, "no route") || strings.Contains(s, "unreachable")
}

// detect connects and waits briefly for a server greeting: "SSH-" means
// SSH, an SMTP/FTP/IMAP/POP3 greeting means STARTTLS, silence means the
// server is waiting for a TLS ClientHello.
func detect(ctx context.Context, cfg Config, addr string) (proto, starttls string, err error) {
	dctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	var c net.Conn
	if cfg.Dial != nil {
		c, err = cfg.Dial(dctx, "tcp", addr)
	} else {
		var d net.Dialer
		c, err = d.DialContext(dctx, "tcp", addr)
	}
	if err != nil {
		return "", "", err
	}
	defer c.Close()
	wait := 1500 * time.Millisecond
	if cfg.Timeout < wait {
		wait = cfg.Timeout
	}
	c.SetReadDeadline(time.Now().Add(wait))
	line, _ := bufio.NewReader(c).ReadString('\n')
	switch {
	case strings.HasPrefix(line, "SSH-"):
		return "ssh", "", nil
	case strings.HasPrefix(line, "* OK"):
		return "tls", "imap", nil
	case strings.HasPrefix(line, "+OK"):
		return "tls", "pop3", nil
	case strings.HasPrefix(line, "220"):
		if strings.Contains(strings.ToUpper(line), "FTP") {
			return "tls", "ftp", nil
		}
		return "tls", "smtp", nil
	}
	return "tls", "", nil
}

// SortServices orders results by host then port.
func SortServices(s []model.ServiceResult) {
	sort.SliceStable(s, func(i, j int) bool {
		if s[i].Host != s[j].Host {
			return s[i].Host < s[j].Host
		}
		return s[i].Port < s[j].Port
	})
}

// dnssecZone recognises "dnssec:example.com" and "dnssec:example.com@resolver".
func dnssecZone(spec string) (zone, resolver string, ok bool) {
	if !strings.HasPrefix(strings.ToLower(spec), "dnssec:") {
		return "", "", false
	}
	z := strings.TrimSpace(spec[7:])
	if i := strings.Index(z, "@"); i >= 0 {
		z, resolver = z[:i], z[i+1:]
	}
	z = strings.Trim(z, "./")
	return strings.ToLower(z), resolver, z != ""
}

// ikeHost recognises "ike://host" and "ipsec://host".
func ikeHost(spec string) (string, bool) {
	l := strings.ToLower(spec)
	for _, p := range []string{"ike://", "ipsec://"} {
		if strings.HasPrefix(l, p) {
			h := strings.TrimSuffix(spec[len(p):], "/")
			if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h, "]") && strings.Count(h, ":") == 1 {
				h = h[:i]
			}
			return strings.Trim(h, "[]"), h != ""
		}
	}
	return "", false
}

// schemeTarget recognises smb://host[:port], kerberos://[REALM@]host[:port]
// and krb://… targets.
func schemeTarget(spec string) (host, realm string, port int, proto string, ok bool) {
	l := strings.ToLower(spec)
	var rest string
	switch {
	case strings.HasPrefix(l, "smb://"):
		proto, port, rest = "smb", 445, spec[6:]
	case strings.HasPrefix(l, "kerberos://"):
		proto, port, rest = "kerberos", 88, spec[11:]
	case strings.HasPrefix(l, "krb://"):
		proto, port, rest = "kerberos", 88, spec[6:]
	case strings.HasPrefix(l, "snmp://"):
		proto, port, rest = "snmp", 161, spec[7:]
	case strings.HasPrefix(l, "openvpn+tcp://"):
		proto, port, rest = "openvpn-tcp", 1194, spec[14:]
	case strings.HasPrefix(l, "openvpn+udp://"):
		proto, port, rest = "openvpn-udp", 1194, spec[14:]
	case strings.HasPrefix(l, "openvpn://"):
		proto, port, rest = "openvpn", 1194, spec[10:]
	case strings.HasPrefix(l, "wireguard://"):
		proto, port, rest = "wireguard", 51820, spec[12:]
	case strings.HasPrefix(l, "wg://"):
		proto, port, rest = "wireguard", 51820, spec[5:]
	case strings.HasPrefix(l, "quic://"):
		proto, port, rest = "quic", 443, spec[7:]
	case strings.HasPrefix(l, "h3://"):
		proto, port, rest = "quic", 443, spec[5:]
	case strings.HasPrefix(l, "doq://"):
		proto, port, rest = "quic", 853, spec[6:]
	case strings.HasPrefix(l, "nts://"):
		proto, port, rest = "nts", 4460, spec[6:]
	case strings.HasPrefix(l, "ipmi://"):
		proto, port, rest = "ipmi", 623, spec[7:]
	case strings.HasPrefix(l, "vnc://"):
		proto, port, rest = "vnc", 5900, spec[6:]
	case strings.HasPrefix(l, "mssql://"), strings.HasPrefix(l, "sqlserver://"):
		proto, port, rest = "mssql", 1433, spec[strings.Index(spec, "://")+3:]
	case strings.HasPrefix(l, "radsec://"):
		proto, port, rest = "radsec", 2083, spec[9:]
	case strings.HasPrefix(l, "mongodb://"):
		proto, port, rest = "mongodb", 27017, spec[10:]
	case strings.HasPrefix(l, "redis://"), strings.HasPrefix(l, "rediss://"), strings.HasPrefix(l, "valkey://"):
		proto, port, rest = "redis", 6379, spec[strings.Index(spec, "://")+3:]
	default:
		return "", "", 0, "", false
	}
	rest = strings.TrimSuffix(rest, "/")
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		realm, rest = rest[:i], rest[i+1:]
	}
	h, ps, err := net.SplitHostPort(rest)
	if err == nil {
		if p, err := strconv.Atoi(ps); err == nil && p > 0 && p < 65536 {
			port = p
		}
		rest = h
	}
	return strings.Trim(rest, "[]"), strings.ToUpper(realm), port, proto, rest != ""
}

// realmFor returns the configured realm or one derived from host.
func realmFor(realm, host string) string {
	if realm != "" {
		return realm
	}
	return krbscan.DefaultRealm(host)
}

// scanOpenVPN probes the control channel and, when the server answers an
// unauthenticated reset, runs the TLS scanner through it.
func scanOpenVPN(ctx context.Context, cfg Config, j Job, r model.ServiceResult, dialHost, ip, proto string, log func(string)) model.ServiceResult {
	r.Protocol = "openvpn"
	nets := []string{"udp", "tcp"}
	switch proto {
	case "openvpn-tcp":
		nets = []string{"tcp"}
	case "openvpn-udp":
		nets = []string{"udp"}
	}
	ov := &model.OpenVPNResult{Transport: nets[0]}
	var lastErr error
	silent := false
	for _, n := range nets {
		log("OpenVPN reset probe over " + strings.ToUpper(n))
		err := ovpnscan.Probe(ctx, dialHost, j.Port, n, cfg.Timeout, cfg.Dial)
		if err == nil {
			ov.Transport, ov.Responded = n, true
			break
		}
		if err == ovpnscan.ErrNoReset {
			silent = true
		} else {
			lastErr = err
		}
	}
	r.OpenVPN = ov
	if !ov.Responded {
		// A silent reset (UDP, or a TCP port that accepted the connection) is
		// what tls-auth/tls-crypt looks like from outside.
		ov.HMACFirewall = silent
		if !silent && lastErr != nil {
			r.Error = lastErr.Error()
			return r
		}
		AssessOpenVPNOnly(&r)
		return r
	}
	if !cfg.enabled("tls") {
		AssessOpenVPNOnly(&r)
		return r
	}
	log("TLS scan through the OpenVPN control channel (" + ov.Transport + ")")
	sc := tlsscan.New(j.Host, ip, j.Port, tlsscan.Options{OCSP: cfg.enabled("ocsp"), CRL: cfg.enabled("crl"), CT: cfg.enabled("ct"), CrtshDays: cfg.CrtshDays, SNI: cfg.SNI, Timeout: cfg.Timeout, Quick: cfg.Quick, Safe: cfg.Safe,
		ExpiryWarnDays: cfg.ExpiryWarnDays, ExpiryCritDays: cfg.ExpiryCritDays, FetchAIA: !cfg.NoAIA, Now: cfg.Now, Log: log,
		NoHTTP: true, Dial: ovpnscan.Dialer(dialHost, j.Port, ov.Transport, cfg.Timeout, cfg.Dial)})
	res, err := sc.Scan(ctx)
	if err != nil && (res == nil || len(res.Chains) == 0) {
		ov.Error = "TLS through control channel: " + err.Error()
		AssessOpenVPNOnly(&r)
		return r
	}
	ov.TLSScanned = true
	tlsscan.SortSuites(res.CipherSuites)
	r.TLS = res
	AssessTLS(&r)
	log("done, grade " + r.Grade)
	return r
}

// scanQUIC lists the server's QUIC versions, completes QUIC v1 handshakes
// (default groups, then one per key-exchange group) and analyses the
// certificate chain like a TLS chain.
func scanQUIC(ctx context.Context, cfg Config, j Job, r model.ServiceResult, dialHost, ip string, log func(string)) model.ServiceResult {
	r.Protocol, r.Service = "quic", "quic (UDP)"
	if j.Port == 853 {
		r.Service = "doq (DNS over QUIC)"
	}
	addr := net.JoinHostPort(dialHost, strconv.Itoa(j.Port))
	sni := cfg.SNI
	if sni == "" && net.ParseIP(j.Host) == nil {
		sni = j.Host
	}
	o := quicscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial, SNI: sni}
	qr := &model.QUICResult{}
	r.QUIC = qr
	log("QUIC version negotiation")
	if vs, err := quicscan.VersionNegotiation(ctx, addr, o); err == nil {
		for _, v := range vs {
			qr.Versions = append(qr.Versions, quicscan.VersionName(v))
		}
	} else if strings.Contains(err.Error(), "refused") {
		r.Protocol, r.Error = "closed", "UDP port closed (ICMP port unreachable)"
		return r
	}
	tcfg := func(curves ...tls.CurveID) *tls.Config {
		return &tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: quicscan.DefaultALPN,
			MinVersion: tls.VersionTLS13, CurvePreferences: curves}
	}
	log("QUIC v1 handshake")
	hs, err := quicscan.Handshake(ctx, addr, o, tcfg())
	if err != nil {
		if len(qr.Versions) == 0 {
			r.Error = "no QUIC response: " + err.Error()
			return r
		}
		qr.Error = err.Error()
		AssessQUICOnly(&r)
		return r
	}
	qr.Handshake, qr.ALPN, qr.Retry = true, hs.State.NegotiatedProtocol, hs.Retry
	qr.TransportParams = quicscan.TransportParameters(hs.PeerTransport)
	if !cfg.enabled("tls") {
		AssessQUICOnly(&r)
		return r
	}
	t := &model.TLSResult{SNI: sni, ALPN: []string{qr.ALPN}}
	t.Protocols = []model.ProtocolSupport{{Name: "TLS 1.3", Version: tls.VersionTLS13, Supported: true}}
	t.CipherSuites = []model.CipherSuite{tlsreg.DescribeSuite(hs.State.CipherSuite, "TLS 1.3")}
	for _, g := range []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521} {
		if ctx.Err() != nil {
			break
		}
		log("QUIC handshake with group " + tlsreg.GroupName(uint16(g)))
		if _, err := quicscan.Handshake(ctx, addr, o, tcfg(g)); err == nil {
			t.Groups = append(t.Groups, tlsreg.DescribeGroup(uint16(g), "TLS 1.3"))
		}
	}
	if len(t.Groups) > 0 {
		t.NegotiatedPQ = t.Groups[0].Name
	}
	ocsp := len(hs.State.OCSPResponse) > 0
	t.OCSPStapled = ocsp
	var certs [][]byte
	for _, c := range hs.State.PeerCertificates {
		certs = append(certs, c.Raw)
	}
	sc := tlsscan.New(j.Host, ip, j.Port, tlsscan.Options{OCSP: cfg.enabled("ocsp"), CRL: cfg.enabled("crl"), CT: cfg.enabled("ct"), CrtshDays: cfg.CrtshDays, SNI: sni, Timeout: cfg.Timeout, ExpiryWarnDays: cfg.ExpiryWarnDays,
		ExpiryCritDays: cfg.ExpiryCritDays, FetchAIA: !cfg.NoAIA, Now: cfg.Now, Log: log})
	sc.AnalyzeChain(ctx, t, certs, "QUIC handshake")
	r.TLS = t
	AssessTLS(&r)
	log("done, grade " + r.Grade)
	return r
}

// scanNTS runs the NTS-KE exchange and the TLS analysis (with ALPN ntske/1,
// which NTS-KE servers may require).
func scanNTS(ctx context.Context, cfg Config, j Job, r model.ServiceResult, dialHost, ip string, log func(string)) model.ServiceResult {
	r.Protocol, r.Service = "nts", "nts-ke (TLS)"
	sni := cfg.SNI
	if sni == "" && net.ParseIP(j.Host) == nil {
		sni = j.Host
	}
	log("NTS-KE exchange")
	nts, err := ntsscan.Scan(ctx, dialHost, j.Port, ntsscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial, SNI: sni})
	if err != nil {
		if isConnErr(err) && !strings.Contains(err.Error(), "handshake") {
			r.Protocol, r.Error = "closed", err.Error()
			return r
		}
		nts = &model.NTSResult{Error: err.Error()}
	}
	r.NTS = nts
	if !cfg.enabled("tls") {
		AssessNTSOnly(&r)
		return r
	}
	log("TLS scan (ALPN " + ntsscan.ALPN + ")")
	sc := tlsscan.New(j.Host, ip, j.Port, tlsscan.Options{OCSP: cfg.enabled("ocsp"), CRL: cfg.enabled("crl"), CT: cfg.enabled("ct"), CrtshDays: cfg.CrtshDays, SNI: sni, Timeout: cfg.Timeout, Quick: cfg.Quick, Safe: cfg.Safe,
		ALPN: []string{ntsscan.ALPN}, NoHTTP: true, FetchAIA: !cfg.NoAIA, ExpiryWarnDays: cfg.ExpiryWarnDays,
		ExpiryCritDays: cfg.ExpiryCritDays, Now: cfg.Now, Log: log, Dial: cfg.Dial})
	res, err := sc.Scan(ctx)
	if err != nil && (res == nil || len(res.Chains) == 0) {
		r.Error = err.Error()
		AssessNTSOnly(&r)
		return r
	}
	tlsscan.SortSuites(res.CipherSuites)
	r.TLS = res
	AssessTLS(&r)
	log("done, grade " + r.Grade)
	return r
}

func sniFor(cfg Config, host string) string {
	if cfg.SNI == "" && net.ParseIP(host) == nil {
		return host
	}
	return cfg.SNI
}

// scanMSSQL reads SQL Server's PRELOGIN answer and scans its TLS, which
// travels inside TDS packets (TDS 7.x) or directly (TDS 8.0 strict).
func scanMSSQL(ctx context.Context, cfg Config, j Job, r model.ServiceResult, dialHost, ip string, log func(string)) model.ServiceResult {
	r.Protocol, r.Service = "mssql", "mssql (TDS)"
	sni := sniFor(cfg, j.Host)
	o := mssqlscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial, SNI: sni}
	log("SQL Server PRELOGIN")
	ms, err := mssqlscan.Scan(ctx, dialHost, j.Port, o)
	if err != nil {
		r.Error = err.Error()
		if isConnErr(err) {
			r.Protocol = "closed"
		}
		return r
	}
	r.MSSQL = ms
	if !cfg.enabled("tls") || ms.EncryptionCode == mssqlscan.EncryptNotSup {
		AssessMSSQLOnly(&r)
		return r
	}
	topts := tlsscan.Options{OCSP: cfg.enabled("ocsp"), CRL: cfg.enabled("crl"), CT: cfg.enabled("ct"), CrtshDays: cfg.CrtshDays, SNI: sni, Timeout: cfg.Timeout, Quick: cfg.Quick, Safe: cfg.Safe, NoHTTP: true, FetchAIA: !cfg.NoAIA,
		ExpiryWarnDays: cfg.ExpiryWarnDays, ExpiryCritDays: cfg.ExpiryCritDays, Now: cfg.Now, Log: log}
	if ms.StrictOnly {
		log("TLS scan (TDS 8.0, ALPN " + mssqlscan.ALPN8 + ")")
		topts.ALPN, topts.Dial = []string{mssqlscan.ALPN8}, cfg.Dial
	} else {
		log("TLS scan through TDS PRELOGIN packets")
		topts.Dial = mssqlscan.Dialer(dialHost, j.Port, o)
	}
	res, err := tlsscan.New(j.Host, ip, j.Port, topts).Scan(ctx)
	if err != nil && (res == nil || len(res.Chains) == 0) {
		ms.Error = "TLS: " + err.Error()
		AssessMSSQLOnly(&r)
		return r
	}
	ms.TLSScanned = true
	tlsscan.SortSuites(res.CipherSuites)
	r.TLS = res
	AssessTLS(&r)
	log("done, grade " + r.Grade)
	return r
}

func radsecProbe(ctx context.Context, cfg Config, j Job, dialHost string, log func(string)) *model.RadSecResult {
	log("RadSec client-certificate and RADIUS/1.1 probes")
	rr, err := radsecscan.Scan(ctx, dialHost, j.Port, radsecscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial, SNI: sniFor(cfg, j.Host)})
	if err != nil {
		log("RadSec: " + err.Error())
		return nil
	}
	return rr
}

func scanRadSec(ctx context.Context, cfg Config, j Job, r model.ServiceResult, dialHost, ip string, log func(string)) model.ServiceResult {
	rr := radsecProbe(ctx, cfg, j, dialHost, log)
	if rr == nil {
		rr = &model.RadSecResult{Error: "TLS handshake failed"}
	}
	return scanRadSecWith(ctx, cfg, j, r, dialHost, ip, rr, log)
}

func scanRadSecWith(ctx context.Context, cfg Config, j Job, r model.ServiceResult, dialHost, ip string, rr *model.RadSecResult, log func(string)) model.ServiceResult {
	r.Protocol, r.Service, r.RadSec = "radsec", "radsec (RADIUS/TLS)", rr
	if !cfg.enabled("tls") {
		AssessRadSecOnly(&r)
		return r
	}
	log("TLS scan")
	res, err := tlsscan.New(j.Host, ip, j.Port, tlsscan.Options{OCSP: cfg.enabled("ocsp"), CRL: cfg.enabled("crl"), CT: cfg.enabled("ct"), CrtshDays: cfg.CrtshDays, SNI: sniFor(cfg, j.Host), Timeout: cfg.Timeout, Quick: cfg.Quick, Safe: cfg.Safe,
		NoHTTP: true, FetchAIA: !cfg.NoAIA, ExpiryWarnDays: cfg.ExpiryWarnDays, ExpiryCritDays: cfg.ExpiryCritDays, Now: cfg.Now, Log: log, Dial: cfg.Dial}).Scan(ctx)
	if err != nil && (res == nil || len(res.Chains) == 0) {
		r.Error = err.Error()
		if isConnErr(err) && rr.Error != "" {
			r.Protocol = "closed"
			r.RadSec = nil
			return r
		}
		AssessRadSecOnly(&r)
		return r
	}
	tlsscan.SortSuites(res.CipherSuites)
	r.TLS = res
	AssessTLS(&r)
	log("done, grade " + r.Grade)
	return r
}

// scanDatabase checks MongoDB or Redis: TLS and unencrypted access,
// authentication, and the full TLS analysis when TLS is offered.
func scanDatabase(ctx context.Context, cfg Config, j Job, r model.ServiceResult, dialHost, ip, kind string, log func(string)) model.ServiceResult {
	r.Protocol = kind
	sni := sniFor(cfg, j.Host)
	var tlsOn bool
	var err error
	switch kind {
	case "mongodb":
		r.Service = "mongodb"
		log("MongoDB TLS, handshake and authentication probes")
		var res *model.MongoDBResult
		res, err = mongoscan.Scan(ctx, dialHost, j.Port, mongoscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial, SNI: sni})
		if err == nil {
			r.MongoDB, tlsOn = res, res.TLS
		}
	case "redis":
		r.Service = "redis"
		log("Redis TLS, PING and authentication probes")
		var res *model.RedisResult
		res, err = redisscan.Scan(ctx, dialHost, j.Port, redisscan.Options{Timeout: cfg.Timeout, Dial: cfg.Dial, SNI: sni})
		if err == nil {
			r.Redis, tlsOn = res, res.TLS
		}
	}
	if err != nil {
		r.Error = err.Error()
		if isConnErr(err) && !strings.Contains(err.Error(), "not a ") {
			r.Protocol = "closed"
		}
		return r
	}
	if !tlsOn || !cfg.enabled("tls") {
		AssessDatabaseOnly(&r)
		return r
	}
	log("TLS scan")
	res, err := tlsscan.New(j.Host, ip, j.Port, tlsscan.Options{OCSP: cfg.enabled("ocsp"), CRL: cfg.enabled("crl"), CT: cfg.enabled("ct"), CrtshDays: cfg.CrtshDays, SNI: sni, Timeout: cfg.Timeout, Quick: cfg.Quick, Safe: cfg.Safe, NoHTTP: true,
		FetchAIA: !cfg.NoAIA, ExpiryWarnDays: cfg.ExpiryWarnDays, ExpiryCritDays: cfg.ExpiryCritDays, Now: cfg.Now, Log: log, Dial: cfg.Dial}).Scan(ctx)
	if err != nil && (res == nil || len(res.Chains) == 0) {
		r.Error = "TLS: " + err.Error()
		AssessDatabaseOnly(&r)
		return r
	}
	tlsscan.SortSuites(res.CipherSuites)
	r.TLS = res
	AssessTLS(&r)
	log("done, grade " + r.Grade)
	return r
}

// certBearing reports whether a protocol can serve an X.509 certificate.
func certBearing(proto string) bool {
	switch proto {
	case "ssh", "dns", "dnssec", "ike", "smb", "kerberos", "snmp", "wireguard", "ipmi", "vnc":
		return false
	}
	return true
}

var (
	caaMu    sync.Mutex
	caaCache = map[string]*model.CAAResult{}
)

// dnsRecordChecks looks up the CAA set of the host name and the TLSA
// records of host:port (skipped for IP-address targets).
func dnsRecordChecks(ctx context.Context, cfg Config, j Job, r *model.ServiceResult, log func(string)) {
	if net.ParseIP(j.Host) != nil || !strings.Contains(j.Host, ".") {
		return
	}
	o := dnsscan.Options{Timeout: cfg.Timeout, Resolver: cfg.Resolver, Dial: cfg.Dial}
	if o.Timeout > 5*time.Second {
		o.Timeout = 5 * time.Second
	}
	if cfg.enabled("caa") {
		key := cfg.Resolver + "|" + strings.ToLower(j.Host)
		caaMu.Lock()
		c, ok := caaCache[key]
		caaMu.Unlock()
		if !ok {
			log("CAA lookup")
			var err error
			if c, err = dnsscan.LookupCAA(ctx, j.Host, o); err != nil {
				c = &model.CAAResult{Name: j.Host, Error: err.Error()}
			}
			caaMu.Lock()
			caaCache[key] = c
			caaMu.Unlock()
		}
		cp := *c
		cp.Records = append([]model.CAARecord(nil), c.Records...)
		r.CAA = &cp
	}
	if cfg.enabled("dane") {
		log("TLSA lookup")
		d, err := dnsscan.LookupTLSA(ctx, j.Host, j.Port, o)
		if err != nil {
			d = &model.DANEResult{Error: err.Error()}
		}
		r.DANE = d
	}
}
