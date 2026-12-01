package scanner

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

func TestSTSMatches(t *testing.T) {
	p := []string{"mail.example.com", "*.mx.example.net"}
	for host, want := range map[string]bool{"mail.example.com": true, "MAIL.example.com.": true, "a.mx.example.net": true,
		"b.a.mx.example.net": false, "mx.example.net": false, "other.example.com": false} {
		if stsMatches(p, host) != want {
			t.Errorf("%s: want %v", host, want)
		}
	}
}

func TestMXPlanAndPolicy(t *testing.T) {
	oldMX, oldTXT, oldClient := lookupMX, lookupTXT, mtaSTSClient
	defer func() { lookupMX, lookupTXT, mtaSTSClient = oldMX, oldTXT, oldClient }()
	lookupMX = func(d string) ([]string, error) { return []string{"mx1." + d, "mx2." + d}, nil }
	lookupTXT = func(_ context.Context, name string) ([]string, error) {
		switch name {
		case "_mta-sts.example.org":
			return []string{"v=STSv1; id=2026"}, nil
		case "_smtp._tls.example.org":
			return []string{"v=TLSRPTv1; rua=mailto:tls@example.org"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "mta-sts.example.org" || r.URL.Path != "/.well-known/mta-sts.txt" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte("version: STSv1\r\nmode: enforce\r\nmx: mx1.example.org\r\nmax_age: 604800\r\n"))
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	mtaSTSClient = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}

	jobs, err := Plan(Config{Targets: []string{"mx:example.org"}})
	if err != nil || len(jobs) != 2 || jobs[0].Port != 25 || jobs[0].Host != "mx1.example.org" {
		t.Fatalf("plan: %v %+v", err, jobs)
	}
	mp := CheckMailPolicy(context.Background(), "example.org", 5*time.Second)
	if mp.MTASTSMode != "enforce" || mp.MTASTSMaxAge != 604800 || mp.TLSRPT == "" {
		t.Fatalf("policy: %+v", mp)
	}
	var titles []string
	for _, f := range mp.Findings {
		titles = append(titles, f.Title)
	}
	all := strings.Join(titles, "|")
	if !strings.Contains(all, "MTA-STS enforced") || !strings.Contains(all, "MX host not covered") {
		t.Fatalf("findings: %s", all)
	}
	mp = CheckMailPolicy(context.Background(), "nopolicy.example", time.Second)
	if mp.Findings[0].Title != "No MTA-STS policy" {
		t.Fatalf("no policy: %+v", mp.Findings)
	}
}

func TestSortServices(t *testing.T) {
	d := func(n int) *int { return &n }
	s := []model.ServiceResult{
		{Host: "b", Port: 443, Grade: "C", TLSVersion: "TLS 1.2", CertDaysLeft: d(10)},
		{Host: "a", Port: 22, Grade: "A+", TLSVersion: "", CertDaysLeft: nil},
		{Host: "c", Port: 8443, Grade: "T", TLSVersion: "TLS 1.3", CertDaysLeft: d(-3)},
	}
	order := func() string {
		var o []string
		for _, x := range s {
			o = append(o, x.Host)
		}
		return strings.Join(o, "")
	}
	for _, c := range []struct {
		key  string
		desc bool
		want string
	}{{"grade", false, "abc"}, {"grade", true, "cba"}, {"expiry", false, "cba"}, {"port", true, "cba"}, {"tls", false, "cba"}, {"host", true, "cba"}} {
		model.SortServices(s, c.key, c.desc)
		if order() != c.want {
			t.Errorf("%s desc=%v: %s want %s", c.key, c.desc, order(), c.want)
		}
	}
}
