package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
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

func TestSMBKerberosTargetsAndAssess(t *testing.T) {
	jobs, err := Plan(Config{Targets: []string{"smb://fs.corp.example", "kerberos://CORP.EXAMPLE@dc1.corp.example:88", "krb://dc2.corp.example"}})
	if err != nil || len(jobs) != 3 {
		t.Fatalf("%v %+v", err, jobs)
	}
	if jobs[0].Proto != "smb" || jobs[0].Port != 445 || jobs[1].Proto != "kerberos" || jobs[1].Realm != "CORP.EXAMPLE" || jobs[1].Host != "dc1.corp.example" {
		t.Fatalf("%+v", jobs)
	}
	if realmFor("", "dc2.corp.example") != "CORP.EXAMPLE" {
		t.Fatal("realmFor")
	}

	s := model.ServiceResult{SMB: &model.SMBResult{SMB1: true, SigningEnabled: true, MaxDialect: "SMB 2.1",
		Dialects:       []model.SMBDialect{{Name: "SMB 1", Supported: true}, {Name: "SMB 2.1", Code: 0x0210, Supported: true}},
		AuthMechanisms: []string{"NTLMSSP"}, NetBIOSComputer: "OLD01", OSVersion: "6.1 build 7601 (Windows 7 / Server 2008 R2)"}}
	AssessSMB(&s)
	titles := findingTitles(s.Findings)
	for _, want := range []string{"SMBv1 enabled", "SMB signing not required", "No SMB 3.x support", "End-of-life Windows version", "Host details disclosed"} {
		if !strings.Contains(titles, want) {
			t.Errorf("missing %q in %s", want, titles)
		}
	}
	if s.Grade != "C" {
		t.Errorf("smb grade %s", s.Grade)
	}

	f := false
	k := model.ServiceResult{KRB: &model.KerberosResult{Principal: "svc", PreauthRequired: &f, ClockSkew: "7m0s",
		Etypes: []model.KerberosEtype{{ID: 23, Name: "rc4-hmac", Supported: true, Strength: "weak"}, {ID: 3, Name: "des-cbc-md5", Supported: true, Strength: "insecure"}, {ID: 18, Name: "aes256-cts-hmac-sha1-96", Supported: true, Strength: "strong"}}}}
	AssessKerberos(&k)
	titles = findingTitles(k.Findings)
	for _, want := range []string{"AS-REP roastable", "DES Kerberos", "RC4/3DES", "clock skew", "AES-SHA2"} {
		if !strings.Contains(titles, want) {
			t.Errorf("missing %q in %s", want, titles)
		}
	}
}

func TestSNMPOpenVPNTargetsAndAssess(t *testing.T) {
	jobs, err := Plan(Config{Targets: []string{"snmp://sw1.example", "openvpn://vpn.example", "openvpn+tcp://vpn.example:443"}})
	if err != nil || len(jobs) != 3 {
		t.Fatalf("%v %+v", err, jobs)
	}
	if jobs[0].Proto != "snmp" || jobs[0].Port != 161 || jobs[1].Proto != "openvpn" || jobs[1].Port != 1194 || jobs[2].Proto != "openvpn-tcp" || jobs[2].Port != 443 {
		t.Fatalf("%+v", jobs)
	}

	s := model.ServiceResult{SNMP: &model.SNMPResult{V3: true, EngineFormat: "MAC", EngineEnterprise: "Cisco", EngineData: "00:11:22:33:44:55",
		V2cCommunities: []string{"public"}, SysDescr: "Cisco IOS"}}
	AssessSNMP(&s)
	titles := findingTitles(s.Findings)
	for _, want := range []string{`SNMPv2c read access with community "public"`, "engine ID discloses a MAC", "SNMPv3 enabled"} {
		if !strings.Contains(titles, want) {
			t.Errorf("missing %q in %s", want, titles)
		}
	}
	if s.Grade == "A" || s.Grade == "A+" {
		t.Errorf("snmp grade %s", s.Grade)
	}

	o := model.ServiceResult{OpenVPN: &model.OpenVPNResult{Transport: "udp", HMACFirewall: true}}
	AssessOpenVPNOnly(&o)
	if !strings.Contains(findingTitles(o.Findings), "No answer to unauthenticated") {
		t.Error(findingTitles(o.Findings))
	}
	o = model.ServiceResult{OpenVPN: &model.OpenVPNResult{Transport: "udp", Responded: true}}
	AssessOpenVPNOnly(&o)
	if !strings.Contains(findingTitles(o.Findings), "not HMAC-protected") {
		t.Error(findingTitles(o.Findings))
	}
}

func TestWireGuardQUICTargetsAndAssess(t *testing.T) {
	jobs, err := Plan(Config{Targets: []string{"wireguard://vpn.example", "wg://vpn2.example:51821", "quic://www.example", "doq://dns.example", "www.example:443"}, QUIC: true})
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		proto string
		port  int
	}{{"wireguard", 51820}, {"wireguard", 51821}, {"quic", 443}, {"quic", 853}, {"", 443}}
	if len(jobs) != len(want) {
		t.Fatalf("%+v", jobs)
	}
	for i, w := range want {
		if jobs[i].Proto != w.proto || jobs[i].Port != w.port {
			t.Errorf("job %d: %+v", i, jobs[i])
		}
	}
	// --quic adds a QUIC job next to each TLS job on 443.
	jobs, _ = Plan(Config{Targets: []string{"a.example"}, Ports: "443,8443", QUIC: true})
	if len(jobs) != 3 || jobs[1].Proto != "quic" || jobs[1].Port != 443 {
		t.Fatalf("--quic: %+v", jobs)
	}

	for _, c := range []struct {
		r     model.WireGuardResult
		title string
	}{
		{model.WireGuardResult{State: "open|filtered"}, "silent to unauthenticated"},
		{model.WireGuardResult{State: "handshake ok", Authenticated: true, HandshakeOK: true}, "without a preshared key"},
		{model.WireGuardResult{State: "handshake ok", Authenticated: true, HandshakeOK: true, PSK: true}, "preshared key in use"},
		{model.WireGuardResult{State: "bad response", Authenticated: true}, "does not authenticate"},
	} {
		r := c.r
		s := model.ServiceResult{WireGuard: &r}
		AssessWireGuard(&s)
		if !strings.Contains(findingTitles(s.Findings), c.title) {
			t.Errorf("%s: %s", c.title, findingTitles(s.Findings))
		}
	}

	q := model.ServiceResult{QUIC: &model.QUICResult{Versions: []string{"QUIC v1 (RFC 9000)", "draft-29", "Google QUIC Q050"}, Error: "x"}}
	AssessQUICOnly(&q)
	titles := findingTitles(q.Findings)
	for _, w := range []string{"Legacy Google QUIC", "draft versions", "handshake failed"} {
		if !strings.Contains(titles, w) {
			t.Errorf("missing %q in %s", w, titles)
		}
	}
}

func TestNTSIPMITargetsAndAssess(t *testing.T) {
	jobs, err := Plan(Config{Targets: []string{"nts://time.example", "ipmi://bmc.example", "time2.example:4460", "bmc2.example:623"}})
	if err != nil || len(jobs) != 4 || jobs[0].Proto != "nts" || jobs[0].Port != 4460 || jobs[1].Proto != "ipmi" || jobs[1].Port != 623 {
		t.Fatalf("%v %+v", err, jobs)
	}
	s := model.ServiceResult{IPMI: &model.IPMIResult{IPMI15: true, IPMI20: true, AuthTypes: []string{"none", "MD5"}, AnonymousLogin: true, PerMessageAuthDisabled: true, Vendor: "Dell (iDRAC)", OEMID: 674}}
	AssessIPMI(&s)
	titles := findingTitles(s.Findings)
	for _, w := range []string{"reachable", "RAKP", "cipher suite 0", "anonymous login", "'none'", "MD5", "per-message", "KG", "BMC vendor: Dell"} {
		if !strings.Contains(titles, w) {
			t.Errorf("missing %q in %s", w, titles)
		}
	}
	if s.Grade == "A" || s.Grade == "A+" || s.Grade == "B" {
		t.Errorf("ipmi grade %s", s.Grade)
	}

	n := model.ServiceResult{NTS: &model.NTSResult{AEAD: "AEAD_AES_128_GCM_SIV", AEADSupported: []string{"AEAD_AES_128_GCM_SIV"}, Cookies: 2}}
	AssessNTSOnly(&n)
	titles = findingTitles(n.Findings)
	for _, w := range []string{"only 2 cookies", "Mandatory AEAD_AES_SIV_CMAC_256"} {
		if !strings.Contains(titles, w) {
			t.Errorf("missing %q in %s", w, titles)
		}
	}
	tr := &model.TLSResult{Protocols: []model.ProtocolSupport{{Name: "TLS 1.2", Version: 0x0303, Supported: true}, {Name: "TLS 1.3", Version: 0x0304, Supported: true}}}
	if !strings.Contains(findingTitles(ntsFindings(&model.NTSResult{AEAD: "x", Cookies: 8}, tr)), "NTS-KE accepts TLS 1.2") {
		t.Error("TLS 1.2 on NTS-KE not flagged")
	}
}

func TestVNCLDAPAssess(t *testing.T) {
	jobs, err := Plan(Config{Targets: []string{"vnc://desk.example", "desk2.example:5901", "dc.example:3268"}})
	if err != nil || len(jobs) != 3 || jobs[0].Proto != "vnc" || jobs[0].Port != 5900 {
		t.Fatalf("%v %+v", err, jobs)
	}
	v := model.ServiceResult{VNC: &model.VNCResult{Version: "3.8", Security: []model.VNCSecurity{
		{ID: 2, Name: "VNC Authentication (DES challenge)", Rating: "weak, unencrypted"}, {ID: 258, Name: "VeNCrypt TLSVnc", Rating: "anonymous TLS"}}}}
	AssessVNC(&v)
	titles := findingTitles(v.Findings)
	for _, w := range []string{"Unencrypted VNC", "anonymous TLS", "exposed"} {
		if !strings.Contains(titles, w) {
			t.Errorf("missing %q in %s", w, titles)
		}
	}
	none := model.ServiceResult{VNC: &model.VNCResult{Version: "3.8", Security: []model.VNCSecurity{{ID: 1, Name: "None", Rating: "no authentication"}}}}
	AssessVNC(&none)
	if none.Grade != "F" {
		t.Errorf("VNC without auth graded %s", none.Grade)
	}

	l := model.ServiceResult{LDAP: &model.LDAPResult{RootDSE: true, ActiveDirectory: true, Versions: []string{"LDAPv2", "LDAPv3"},
		SASLMechanisms: []string{"GSSAPI", "DIGEST-MD5", "PLAIN"}, DomainLevel: "Windows Server 2008 R2", ForestLevel: "Windows Server 2012 R2",
		AnonymousBind: "accepted", DNSHostName: "dc1.corp.example"}}
	AssessLDAPOnly(&l)
	titles = findingTitles(l.Findings)
	for _, w := range []string{"LDAP without StartTLS", "LDAPv2", "DIGEST-MD5", "SASL PLAIN offered on a clear-text port", "signing and channel binding",
		"domain functional level Windows Server 2008 R2", "forest functional level Windows Server 2012 R2", "Anonymous simple bind", "root DSE"} {
		if !strings.Contains(titles, w) {
			t.Errorf("missing %q in %s", w, titles)
		}
	}
	ok := ldapFindings(&model.LDAPResult{RootDSE: true, StartTLS: true, AnonymousBind: "strongerAuthRequired (8)"}, true)
	if !strings.Contains(findingTitles(ok), "Clear-text simple binds refused") || strings.Contains(findingTitles(ok), "without StartTLS") {
		t.Error(findingTitles(ok))
	}
}

func TestMSSQLRadSecAssess(t *testing.T) {
	jobs, err := Plan(Config{Targets: []string{"mssql://db.example", "sqlserver://db2.example:14330", "db3.example:1433", "radsec://radius.example"}})
	if err != nil || len(jobs) != 4 || jobs[0].Proto != "mssql" || jobs[1].Port != 14330 || jobs[3].Proto != "radsec" || jobs[3].Port != 2083 {
		t.Fatalf("%v %+v", err, jobs)
	}
	m := model.ServiceResult{MSSQL: &model.MSSQLResult{Product: "SQL Server 2014", Version: "12.0.6024", Major: 12, EncryptionCode: 0}}
	AssessMSSQLOnly(&m)
	titles := findingTitles(m.Findings)
	for _, w := range []string{"does not force encryption", "End-of-life SQL Server"} {
		if !strings.Contains(titles, w) {
			t.Errorf("missing %q in %s", w, titles)
		}
	}
	tr := &model.TLSResult{Chains: [][]model.CertInfo{{{Subject: "CN=SSL_Self_Signed_Fallback"}}}}
	if !strings.Contains(findingTitles(mssqlFindings(&model.MSSQLResult{EncryptionCode: 3, Major: 16, TDS8: true}, tr)), "fallback certificate") {
		t.Error("fallback cert not flagged")
	}
	rs := model.ServiceResult{RadSec: &model.RadSecResult{}}
	AssessRadSecOnly(&rs)
	titles = findingTitles(rs.Findings)
	if !strings.Contains(titles, "does not request a client certificate") || !strings.Contains(titles, "RADIUS/1.1 not supported") {
		t.Error(titles)
	}
}

func TestMongoRedisAssess(t *testing.T) {
	jobs, err := Plan(Config{Targets: []string{"mongodb://db.example", "redis://cache.example", "rediss://cache2.example:6380", "db2.example:27017", "c3.example:6380"}})
	if err != nil || len(jobs) != 5 || jobs[0].Proto != "mongodb" || jobs[1].Proto != "redis" || jobs[2].Port != 6380 {
		t.Fatalf("%v %+v", err, jobs)
	}
	f := false
	m := model.ServiceResult{MongoDB: &model.MongoDBResult{Plaintext: true, MaxWireVersion: 13, Version: "5.0", AuthRequired: &f, Databases: 4}}
	AssessDatabaseOnly(&m)
	titles := findingTitles(m.Findings)
	for _, w := range []string{"MongoDB without authentication", "MongoDB without TLS", "End-of-life MongoDB version (5.0)"} {
		if !strings.Contains(titles, w) {
			t.Errorf("missing %q in %s", w, titles)
		}
	}
	if m.Grade != "F" {
		t.Errorf("open MongoDB graded %s", m.Grade)
	}
	tr := true
	rd := model.ServiceResult{Redis: &model.RedisResult{TLS: true, Plaintext: true, AuthRequired: &tr, Server: "Redis", Version: "5.0.7", Reply: "-NOAUTH Authentication required."}}
	AssessDatabaseOnly(&rd)
	titles = findingTitles(rd.Findings)
	for _, w := range []string{"Redis requires authentication", "also accepts unencrypted", "without client certificates", "Redis 5.0.7 is end of life"} {
		if !strings.Contains(titles, w) {
			t.Errorf("missing %q in %s", w, titles)
		}
	}
}

func pemChain(t *testing.T, caOrg string, wildcard bool) ([]model.CertInfo, *x509.Certificate) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{caOrg}, CommonName: caOrg + " R1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &k.PublicKey, k)
	ca, _ := x509.ParseCertificate(caDER)
	name := "mail.example.com"
	if wildcard {
		name = "*.example.com"
	}
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, ca, &lk.PublicKey, k)
	leaf, _ := x509.ParseCertificate(leafDER)
	p := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return []model.CertInfo{{PEM: p(leafDER)}, {PEM: p(caDER), ChainIndex: 1}}, leaf
}

func TestCAADANEFindings(t *testing.T) {
	chain, leaf := pemChain(t, "Let's Encrypt", false)
	s := model.ServiceResult{Port: 25, TLS: &model.TLSResult{Chains: [][]model.CertInfo{chain}},
		CAA:  &model.CAAResult{Name: "mail.example.com", Found: true, FoundAt: "example.com", Records: []model.CAARecord{{Tag: "issue", Value: "digicert.com"}}},
		DANE: &model.DANEResult{Name: "_25._tcp.mail.example.com", Records: []model.TLSARecord{{Usage: 3, Selector: 1, MatchingType: 1, Data: strings.Repeat("00", 32)}, {Usage: 1, Selector: 1, MatchingType: 1, Data: "ab"}}}}
	titles := findingTitles(caaDANEFindings(&s))
	for _, w := range []string{"CAA does not authorize the issuing CA", "No CAA iodef", "not DNSSEC-validated", "TLSA records do not match", "PKIX-TA/PKIX-EE TLSA usage on SMTP"} {
		if !strings.Contains(titles, w) {
			t.Errorf("missing %q in %s", w, titles)
		}
	}
	if s.CAA.Authorized == nil || *s.CAA.Authorized || s.CAA.IssuerDomains[0] != "letsencrypt.org" {
		t.Errorf("caa %+v", s.CAA)
	}

	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	ok := model.ServiceResult{Port: 443, TLS: &model.TLSResult{Chains: [][]model.CertInfo{chain}},
		CAA:  &model.CAAResult{Name: "mail.example.com", Found: true, FoundAt: "example.com", DNSSEC: true, Records: []model.CAARecord{{Tag: "issue", Value: "letsencrypt.org"}, {Tag: "iodef", Value: "mailto:x@example.com"}}},
		DANE: &model.DANEResult{DNSSEC: true, Records: []model.TLSARecord{{Usage: 3, Selector: 1, MatchingType: 1, Data: hex.EncodeToString(spki[:])}}}}
	titles = findingTitles(caaDANEFindings(&ok))
	if !strings.Contains(titles, "CAA authorizes the issuing CA") || !strings.Contains(titles, "TLSA record matches") || strings.Contains(titles, "not DNSSEC") {
		t.Error(titles)
	}
	none := model.ServiceResult{Port: 25, TLS: &model.TLSResult{Chains: [][]model.CertInfo{chain}}, CAA: &model.CAAResult{Name: "x.example"}, DANE: &model.DANEResult{}}
	titles = findingTitles(caaDANEFindings(&none))
	if !strings.Contains(titles, "No CAA record") || !strings.Contains(titles, "No DANE TLSA records") {
		t.Error(titles)
	}
	wc, _ := pemChain(t, "Let's Encrypt", true)
	w := model.ServiceResult{Port: 443, TLS: &model.TLSResult{Chains: [][]model.CertInfo{wc}},
		CAA: &model.CAAResult{Name: "example.com", Found: true, FoundAt: "example.com", Records: []model.CAARecord{{Tag: "issue", Value: "letsencrypt.org"}, {Tag: "issuewild", Value: ";"}}}}
	if !strings.Contains(findingTitles(caaDANEFindings(&w)), "does not authorize") {
		t.Error("issuewild ; not applied to a wildcard certificate")
	}
}

// TestRevocationEndToEnd scans a real TLS server whose leaf points to a
// CRL that revokes it.
func TestRevocationEndToEnd(t *testing.T) {
	now := time.Now()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	var crl []byte
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(crl) }))
	defer web.Close()
	crl, _ = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(99), RevocationTime: now.Add(-time.Hour), ReasonCode: 1}}}, ca, caKey)
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), CRLDistributionPoints: []string{web.URL + "/ca.crl"}}, ca, &lk.PublicKey, caKey)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: lk}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	r := ScanOne(context.Background(), Config{Timeout: 3 * time.Second, Quick: true, Safe: true}, Job{Input: "127.0.0.1", Host: "127.0.0.1", Port: port, Proto: "tls"}, nil)
	if r.TLS == nil || r.TLS.Revocation == nil || r.TLS.Revocation.CRL == nil {
		t.Fatalf("no revocation result: %+v / %v", r.TLS, r.Error)
	}
	// The private test CA makes the grade T; the revocation still caps the
	// grade-if-trusted at F.
	if !r.TLS.Revocation.CRL.Revoked || !r.TLS.Revocation.CRL.SignatureValid || r.Grade != "T" || r.GradeIfTrusted != "F" {
		t.Fatalf("crl %+v grade %s/%s", r.TLS.Revocation.CRL, r.Grade, r.GradeIfTrusted)
	}
	if !strings.Contains(findingTitles(r.Findings), "Certificate revoked (CRL)") {
		t.Error(findingTitles(r.Findings))
	}
	// --disable crl turns it off.
	r = ScanOne(context.Background(), Config{Timeout: 3 * time.Second, Quick: true, Safe: true, Disable: []string{"crl"}}, Job{Input: "127.0.0.1", Host: "127.0.0.1", Port: port, Proto: "tls"}, nil)
	if r.TLS != nil && r.TLS.Revocation != nil && r.TLS.Revocation.CRL != nil {
		t.Error("CRL checked although disabled")
	}
	_ = ca
}

func TestPKIFindings(t *testing.T) {
	tr := true
	past := time.Now().Add(-time.Hour)
	f := pkiFindings(&model.TLSResult{ChainTrusted: &tr,
		Revocation: &model.RevocationResult{IssuerKnown: true, MustStaple: true, OCSP: &model.OCSPCheck{URL: "http://ocsp", Status: "good", NextUpdate: &past, ResponseMs: 3000}},
		CT:         &model.CTResult{Embedded: 1, Required: 2, LifetimeDays: 90, Search: &model.CTSearch{Domain: "example.com", Days: 90, Total: 5, Issuers: []model.CTIssuer{{Issuer: "LE", Count: 4}, {Issuer: "Other", Count: 1}}}}}, time.Time{})
	titles := findingTitles(f)
	for _, w := range []string{"OCSP status good", "OCSP response expired", "Slow OCSP responder", "Must-Staple", "Too few SCTs", "different CAs", "invalid"} {
		if !strings.Contains(titles, w) {
			t.Errorf("missing %q in %s", w, titles)
		}
	}
}
