package scanner

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

func TestPlanNewTargets(t *testing.T) {
	jobs, err := Plan(Config{Targets: []string{"ike://vpn.example.com", "dnssec:Example.COM@9.9.9.9", "ns.example.com:53", "rdp.example.com:3389"}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Job{}
	for _, j := range jobs {
		got[j.Host+"|"+strings.TrimSpace(j.Proto)+"|"+string(rune('0'+j.Port%10))] = j
	}
	var ike, dnssec int
	for _, j := range jobs {
		switch j.Proto {
		case "ike":
			ike++
		case "dnssec":
			dnssec++
			if j.Host != "example.com" || j.Resolver != "9.9.9.9" {
				t.Errorf("dnssec job %+v", j)
			}
		}
	}
	if ike != 2 || dnssec != 1 || len(jobs) != 5 {
		t.Fatalf("jobs %+v", jobs)
	}
	if j, _ := Plan(Config{Targets: []string{"a.example"}, Ports: "all"}); len(j) < 45 {
		t.Error("all ports")
	}
}

func TestDisabledChecks(t *testing.T) {
	res, _ := Run(context.Background(), Config{Targets: []string{"127.0.0.1:22", "127.0.0.1:500", "dnssec:example.com"},
		Disable: []string{"ssh", "ike", "dns"}, Timeout: time.Second}, Progress{})
	for _, s := range res.Services {
		if !strings.HasSuffix(s.Error, "disabled") {
			t.Errorf("%s:%d not disabled: %+v", s.Host, s.Port, s)
		}
	}
	c := Config{Disable: []string{"RDP "}}
	if c.enabled("rdp") || !c.enabled("tls") {
		t.Error("enabled()")
	}
}

func TestAssessIKE(t *testing.T) {
	s := model.ServiceResult{IKE: &model.IKEResult{IKEv2: true, IKEv1MainMode: true, IKEv1Aggressive: true, IKEv1AggressivePSK: true,
		PreferredGroup: "MODP-1024", Transforms: []model.IKETransform{
			{Type: "encryption", Name: "DES", Supported: true, Strength: "insecure"},
			{Type: "addke", Name: "ML-KEM-768 (additional key exchange)", Supported: true, Strength: "strong", Quantum: model.QuantumSafe},
		}}}
	AssessIKE(&s)
	if s.Grade != "C" || s.Quantum.KeyExchange != model.QuantumHybrid {
		t.Fatalf("grade %s quantum %+v findings %+v", s.Grade, s.Quantum, s.Findings)
	}
	titles := findingTitles(s.Findings)
	for _, want := range []string{"IKEv1 Aggressive Mode with pre-shared key", "Insecure IKE algorithms accepted", "Weak preferred Diffie-Hellman group", "ML-KEM-1024 not offered"} {
		if !strings.Contains(titles, want) {
			t.Errorf("missing %q in %s", want, titles)
		}
	}
}

func findingTitles(f []model.Finding) string {
	var t []string
	for _, x := range f {
		t = append(t, x.Title)
	}
	return strings.Join(t, " | ")
}

func TestAssessDNS(t *testing.T) {
	v := false
	s := model.ServiceResult{DNS: &model.DNSResult{UDP: true, Recursive: true, OpenResolver: true, Validates: &v, Version: "9.11"}}
	AssessDNSServer(&s)
	titles := findingTitles(s.Findings)
	if s.Grade != "C" || !strings.Contains(titles, "Open recursive resolver") || !strings.Contains(titles, "DNS over TCP not available") {
		t.Fatalf("%s %s", s.Grade, titles)
	}

	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	ok := true
	z := model.ServiceResult{DNS: &model.DNSResult{Zone: "example.com", Signed: true, Secure: false,
		Keys:       []model.DNSKey{{Tag: 1, AlgName: "RSASHA1", Algorithm: 5, Bits: 1024, Strength: "weak"}},
		DS:         []model.DNSDS{{Tag: 1, DigestType: 1, Matches: false}},
		Signatures: []model.DNSSig{{Covers: "SOA", Tag: 1, Valid: &ok, Inception: now.Add(-48 * time.Hour), Expiration: now.Add(30 * time.Hour), DaysLeft: 1}},
		Denial:     "NSEC3", NSEC3Iter: 150, NSEC3Salt: "ab",
		Nameservers: []model.DNSNameserver{{Name: "a", UDP: true, TCP: true, Serial: 1}, {Name: "b", UDP: true, Serial: 2, Recursion: true}}}}
	AssessDNSSEC(&z, Config{Now: now})
	titles = findingTitles(z.Findings)
	for _, want := range []string{"DS record does not match any DNSKEY", "expires within 3 days", "Weak DNSSEC key", "NSEC3 uses 150", "different SOA serials", "also recurses", "SHA-1 digest", "Nameserver without TCP"} {
		if !strings.Contains(titles, want) {
			t.Errorf("missing %q in %s", want, titles)
		}
	}
	if z.Grade != "F" || z.CertDaysLeft == nil {
		t.Errorf("grade %s", z.Grade)
	}
}

func TestAssessRDP(t *testing.T) {
	s := model.ServiceResult{RDP: &model.RDPResult{StandardSecurity: true}}
	AssessRDPOnly(&s)
	if s.Grade != "C" || !strings.Contains(findingTitles(s.Findings), "Network Level Authentication not required") {
		t.Fatalf("%s %+v", s.Grade, s.Findings)
	}
}
