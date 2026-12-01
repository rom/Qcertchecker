package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

func sample() *model.ScanResult {
	days := 12
	na := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	tr := false
	cert := model.CertInfo{Kind: "x509-certificate", Subject: "CN=<script>x</script>", KeyAlgorithm: "RSA", KeyBits: 2048, KeyQuantum: model.QuantumVulnerable,
		NotAfter: &na, DaysLeft: &days, FingerprintSHA256: "AA:BB", Findings: []model.Finding{{Severity: model.SevMedium, Category: "certificate", Title: "Expires soon"}}}
	return &model.ScanResult{Tool: "qcertchecker", Version: "test", Started: time.Unix(0, 0).UTC(), Targets: []string{"example.com"},
		Services: []model.ServiceResult{
			{Host: "example.com", Port: 443, Protocol: "tls", Grade: "B", Duration: "1s",
				CAA:      &model.CAAResult{Name: "example.com", Found: true, FoundAt: "example.com", Records: []model.CAARecord{{Tag: "issue", Value: "letsencrypt.org"}}},
				DANE:     &model.DANEResult{Name: "_443._tcp.example.com", Records: []model.TLSARecord{{Usage: 3, Selector: 1, MatchingType: 1, Data: "abcdef", Matches: true}}},
				Quantum:  &model.QuantumSummary{KeyExchange: model.QuantumHybrid, Authentication: model.QuantumVulnerable, Verdict: "ok"},
				Findings: []model.Finding{{Severity: model.SevMedium, Category: "protocol", Title: "TLS 1.0 supported"}},
				TLS: &model.TLSResult{Protocols: []model.ProtocolSupport{{Name: "TLS 1.0", Version: 0x0301, Supported: true}, {Name: "TLS 1.3", Version: 0x0304, Supported: true}},
					CipherSuites: []model.CipherSuite{{Protocol: "TLS 1.3", Name: "TLS_AES_128_GCM_SHA256", Strength: "strong", PFS: true}},
					Groups:       []model.Group{{Name: "X25519MLKEM768", Quantum: model.QuantumHybrid, Strength: "strong"}},
					ServerOrder:  map[string]bool{"TLS 1.0": true}, ChainTrusted: &tr, ChainError: "unknown authority",
					Chains:     [][]model.CertInfo{{cert}},
					Revocation: &model.RevocationResult{OCSP: &model.OCSPCheck{URL: "http://ocsp.example", Status: "good", SignatureValid: true, Signer: "issuer"}, CRL: &model.CRLCheck{URL: "http://crl.example/x.crl", Entries: 3}},
					CT:         &model.CTResult{Embedded: 2, Required: 2, LifetimeDays: 90, Logs: []string{"a", "b"}}}},
			{Host: "ssh.example.com", Port: 22, Protocol: "ssh", Grade: "A",
				SSH: &model.SSHResult{Banner: "SSH-2.0-OpenSSH_9.9", KexAlgorithms: []model.SSHAlgorithm{{Name: "mlkem768x25519-sha256", Strength: "strong", Quantum: model.QuantumHybrid}}, HostKeys: []model.CertInfo{{Kind: "ssh-public-key", KeyAlgorithm: "Ed25519"}}}},
			{Host: "down.example.com", Port: 443, Protocol: "closed", Error: "connection refused"},
			{Host: "rdp.example.com", Port: 3389, Protocol: "rdp", RDP: &model.RDPResult{StandardSecurity: true, Protocols: []model.RDPProtocol{{Name: "Standard RDP security", Supported: true}}}},
			{Host: "vpn.example.com", Port: 4500, Protocol: "ike", IKE: &model.IKEResult{Port: 4500, NATT: true, IKEv2: true, PreferredGroup: "Curve25519",
				Transforms: []model.IKETransform{{Type: "addke", Name: "ML-KEM-768 (additional key exchange)", Supported: true, Strength: "strong", Quantum: model.QuantumSafe}}}},
			{Host: "ns.example.com", Port: 53, Protocol: "dns", DNS: &model.DNSResult{UDP: true, Recursive: true, OpenResolver: true}},
			{Host: "example.com", Port: 53, Protocol: "dnssec", DNS: &model.DNSResult{Zone: "example.com", Signed: true, Denial: "NSEC3", NSEC3Iter: 5,
				Keys: []model.DNSKey{{Tag: 1, Role: "KSK", AlgName: "ECDSAP256SHA256", Bits: 256, Strength: "strong"}}, DS: []model.DNSDS{{Tag: 1, DigestName: "SHA-256"}},
				Signatures: []model.DNSSig{{Covers: "SOA", Tag: 1, Expiration: na, DaysLeft: 3}}, Nameservers: []model.DNSNameserver{{Name: "ns1", UDP: true, Serial: 7}}}},
			{Host: "sw.example.com", Port: 161, Protocol: "snmp", SNMP: &model.SNMPResult{V3: true, EngineID: "80001f88", V2cCommunities: []string{"<public>"}}},
			{Host: "vpn.example.com", Port: 1194, Protocol: "openvpn", OpenVPN: &model.OpenVPNResult{Transport: "udp", Responded: true}},
			{Host: "wg.example.com", Port: 51820, Protocol: "wireguard", WireGuard: &model.WireGuardResult{State: "handshake ok", Authenticated: true, HandshakeOK: true, PSK: true, PeerKey: "AAAA+bbb="}},
			{Host: "example.com", Port: 443, Protocol: "quic", QUIC: &model.QUICResult{Versions: []string{"QUIC v1 (RFC 9000)", "draft-29"}, Handshake: true, ALPN: "h3",
				TransportParams: map[string]string{"max_idle_timeout": "30000 ms"}}},
			{Host: "time.example.com", Port: 4460, Protocol: "nts", NTS: &model.NTSResult{NextProtocols: []string{"NTPv4"}, AEAD: "AEAD_AES_SIV_CMAC_256", Cookies: 8, CookieSize: 100}},
			{Host: "vnc.example.com", Port: 5900, Protocol: "vnc", VNC: &model.VNCResult{Version: "3.8", Security: []model.VNCSecurity{{ID: 1, Name: "None", Rating: "no authentication"}}}},
			{Host: "dc1.example.com", Port: 389, Protocol: "ldap", LDAP: &model.LDAPResult{RootDSE: true, Vendor: "Microsoft Active Directory", Versions: []string{"LDAPv3"}, DomainLevel: "Windows Server 2016"}},
			{Host: "sql.example.com", Port: 1433, Protocol: "mssql", MSSQL: &model.MSSQLResult{Product: "SQL Server 2022", Version: "16.0.1000", Encryption: "required (ENCRYPT_REQ)", EncryptionCode: 3, TDS8: true}},
			{Host: "radius.example.com", Port: 2083, Protocol: "radsec", RadSec: &model.RadSecResult{ClientCertRequested: true, AcceptableCAs: []string{"CN=RADIUS CA"}}},
			{Host: "mongo.example.com", Port: 27017, Protocol: "mongodb", MongoDB: &model.MongoDBResult{Plaintext: true, Version: "7.0", MaxWireVersion: 21}},
			{Host: "cache.example.com", Port: 6379, Protocol: "redis", Redis: &model.RedisResult{Plaintext: true, Server: "Valkey", Version: "8.0.1", Reply: "+PONG"}},
			{Host: "bmc.example.com", Port: 623, Protocol: "ipmi", IPMI: &model.IPMIResult{IPMI20: true, AuthTypes: []string{"MD5"}, AnonymousLogin: true, Vendor: "Supermicro"}},
		},
		Files: []model.FileResult{{Name: "a.pem", Size: 10, Format: "PEM", Items: []model.CertInfo{cert}, Errors: []string{"bad block"}}},
	}
}

func TestAllFormats(t *testing.T) {
	r := sample()
	for _, f := range Formats {
		var b bytes.Buffer
		if err := Write(&b, r, f, f == "text"); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out := b.String()
		if len(out) < 100 {
			t.Fatalf("%s: output too short", f)
		}
		switch f {
		case "json":
			var back model.ScanResult
			if err := json.Unmarshal(b.Bytes(), &back); err != nil || len(back.Services) != 19 {
				t.Fatalf("json roundtrip: %v", err)
			}
		case "html":
			if strings.Contains(out, "<script>x</script>") {
				t.Fatal("html not escaped")
			}
			if !strings.Contains(out, "X25519MLKEM768") || !strings.Contains(out, "mlkem768x25519-sha256") || !strings.Contains(out, "DNSSEC: example.com") || !strings.Contains(out, "NAT-T") || !strings.Contains(out, "RDP security negotiation") ||
				!strings.Contains(out, "&lt;public&gt;") || !strings.Contains(out, "<h3>OpenVPN</h3>") || !strings.Contains(out, "AAAA&#43;bbb=") || !strings.Contains(out, "max_idle_timeout") ||
				!strings.Contains(out, "<h3>NTS-KE</h3>") || !strings.Contains(out, "Supermicro") ||
				!strings.Contains(out, "<h3>VNC</h3>") || !strings.Contains(out, "Microsoft Active Directory") ||
				!strings.Contains(out, "SQL Server 2022") || !strings.Contains(out, "CN=RADIUS CA") ||
				!strings.Contains(out, "<h3>MongoDB</h3>") || !strings.Contains(out, "<h3>Valkey</h3>") ||
				!strings.Contains(out, "<h3>CAA</h3>") || !strings.Contains(out, "_443._tcp.example.com") ||
				!strings.Contains(out, "http://ocsp.example") || !strings.Contains(out, "Certificate Transparency") {
				t.Fatal("html missing content")
			}
		case "pdf":
			if !strings.HasPrefix(out, "%PDF-") {
				t.Fatal("not a pdf")
			}
		case "csv":
			if !strings.Contains(out, "TLS 1.0 supported") || !strings.Contains(out, "a.pem#1") {
				t.Fatal("csv content")
			}
		case "md":
			if !strings.Contains(out, "| example.com:443 | tls |  | B |") {
				t.Fatalf("md summary:\n%s", out)
			}
		}
	}
	if err := Write(&bytes.Buffer{}, r, "nope", false); err == nil {
		t.Fatal("unknown format accepted")
	}
}

func TestSwedish(t *testing.T) {
	r := sample()
	for _, f := range []string{"text", "md", "html"} {
		var b bytes.Buffer
		if err := WriteLang(&b, r, f, false, "sv"); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out := b.String()
		if !strings.Contains(out, "TLS 1.0 stöds") || !strings.Contains(out, "Sammanfattning") {
			t.Errorf("%s not translated:\n%.600s", f, out)
		}
	}
	l := Localize(r, "sv-SE")
	if l.Services[0].Findings[0].Title != "TLS 1.0 stöds" || r.Services[0].Findings[0].Title != "TLS 1.0 supported" {
		t.Fatal("Localize must translate a copy")
	}
	if Localize(r, "en") != r {
		t.Fatal("English is the identity")
	}
}
