package scanner

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// mxDomain recognises "mx:example.com" targets.
func mxDomain(spec string) (string, bool) {
	if !strings.HasPrefix(strings.ToLower(spec), "mx:") {
		return "", false
	}
	d := strings.Trim(strings.TrimSpace(spec[3:]), "./")
	return d, d != ""
}

// lookupMX is replaceable in tests.
var lookupMX = func(domain string) ([]string, error) {
	mx, err := net.LookupMX(domain)
	if err != nil {
		return nil, fmt.Errorf("MX lookup: %w", err)
	}
	var out []string
	for _, m := range mx {
		h := strings.TrimSuffix(m.Host, ".")
		if h != "" {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("domain has no usable MX records (null MX?)")
	}
	return out, nil
}

var lookupTXT = net.DefaultResolver.LookupTXT

// mtaSTSClient fetches MTA-STS policies (RFC 8461 §3.3: HTTPS with a valid
// certificate, no redirects).
var mtaSTSClient = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// CheckMailPolicy evaluates a mail domain's transport-security policy:
// MX records, MTA-STS (RFC 8461) and SMTP TLS reporting (RFC 8460).
func CheckMailPolicy(ctx context.Context, domain string, timeout time.Duration) model.MailPolicy {
	mp := model.MailPolicy{Domain: domain}
	add := func(sev model.Severity, title, detail string) {
		mp.Findings = append(mp.Findings, model.Finding{Severity: sev, Category: "mail", Title: title, Detail: detail})
	}
	mx, err := lookupMX(domain)
	if err != nil {
		mp.Error = err.Error()
		add(model.SevHigh, "No usable MX records", err.Error())
		return mp
	}
	mp.MX = mx

	lctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if txts, err := lookupTXT(lctx, "_mta-sts."+domain); err == nil {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(t), "v=stsv1") {
				mp.MTASTSTXT = t
			}
		}
	}
	if txts, err := lookupTXT(lctx, "_smtp._tls."+domain); err == nil {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(t), "v=tlsrptv1") {
				mp.TLSRPT = t
			}
		}
	}

	if mp.MTASTSTXT == "" {
		add(model.SevLow, "No MTA-STS policy", "Without MTA-STS (RFC 8461) or DANE, sending servers fall back to unauthenticated or plaintext delivery when an attacker strips STARTTLS.")
	} else {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://mta-sts."+domain+"/.well-known/mta-sts.txt", nil)
		resp, err := mtaSTSClient.Do(req)
		switch {
		case err != nil:
			add(model.SevMedium, "MTA-STS policy cannot be fetched", "The _mta-sts TXT record exists but https://mta-sts."+domain+"/.well-known/mta-sts.txt failed: "+err.Error())
		case resp.StatusCode != http.StatusOK:
			resp.Body.Close()
			add(model.SevMedium, "MTA-STS policy cannot be fetched", fmt.Sprintf("HTTP %d from the policy host.", resp.StatusCode))
		default:
			parseSTS(&mp, resp.Body)
			resp.Body.Close()
			switch mp.MTASTSMode {
			case "enforce":
				add(model.SevOK, "MTA-STS enforced", fmt.Sprintf("max_age %d days", mp.MTASTSMaxAge/86400))
			case "testing":
				add(model.SevInfo, "MTA-STS in testing mode", "Failures are reported but delivery is not blocked; switch to mode: enforce once reports are clean.")
			default:
				add(model.SevLow, "MTA-STS mode is none or invalid", "mode: "+mp.MTASTSMode)
			}
			for _, h := range mx {
				if !stsMatches(mp.MTASTSMX, h) {
					add(model.SevMedium, "MX host not covered by the MTA-STS policy", h+" does not match any policy mx pattern ("+strings.Join(mp.MTASTSMX, ", ")+"); enforcing senders will refuse to deliver to it.")
				}
			}
			if mp.MTASTSMaxAge > 0 && mp.MTASTSMaxAge < 86400 {
				add(model.SevLow, "MTA-STS max_age below one day", "Short max_age gives little protection between policy fetches.")
			}
		}
	}
	if mp.TLSRPT == "" {
		add(model.SevInfo, "No SMTP TLS reporting (TLS-RPT)", "Publish _smtp._tls."+domain+" TXT \"v=TLSRPTv1; rua=mailto:…\" to receive delivery-failure reports (RFC 8460).")
	}
	add(model.SevInfo, "DANE/TLSA not checked", "DANE (RFC 7672) needs DNSSEC-validated TLSA lookups, which the standard library resolver does not provide.")
	model.SortFindings(mp.Findings)
	return mp
}

func parseSTS(mp *model.MailPolicy, r io.Reader) {
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(strings.ToLower(k)) {
		case "mode":
			mp.MTASTSMode = v
		case "mx":
			mp.MTASTSMX = append(mp.MTASTSMX, v)
		case "max_age":
			mp.MTASTSMaxAge, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	sort.Strings(mp.MTASTSMX)
}

// stsMatches applies RFC 8461 §4.1 matching (a leading "*." matches one label).
func stsMatches(patterns []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSuffix(p, "."))
		if p == host {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			if ok, _ := path.Match("*"+p[1:], host); ok && strings.Count(host, ".") == strings.Count(p, ".") {
				return true
			}
		}
	}
	return false
}
