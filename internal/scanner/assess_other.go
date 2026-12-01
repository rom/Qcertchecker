package scanner

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/certinfo"
	"github.com/rom/qcertchecker/internal/dnsscan"
	"github.com/rom/qcertchecker/internal/ldapscan"
	"github.com/rom/qcertchecker/internal/model"
	"github.com/rom/qcertchecker/internal/mssqlscan"
	"github.com/rom/qcertchecker/internal/vncscan"
)

// rdpFindings rates an RDP server's security-layer negotiation.
func rdpFindings(r *model.RDPResult) []model.Finding {
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "rdp", Title: title, Detail: detail})
	}
	if r.StandardSecurity {
		add(model.SevHigh, "Standard RDP security accepted", "Legacy RDP encryption (RC4, server key not authenticated) allows man-in-the-middle decryption; require TLS with NLA.")
	}
	switch {
	case r.NLARequired:
		add(model.SevOK, "Network Level Authentication (CredSSP) required", "")
	default:
		add(model.SevMedium, "Network Level Authentication not required", "Clients can reach the login screen without authenticating first, exposing pre-authentication attack surface (e.g. BlueKeep, CVE-2019-0708) and allowing resource exhaustion; require NLA.")
	}
	return f
}

// AssessRDPOnly grades an RDP server where no TLS scan was possible.
func AssessRDPOnly(s *model.ServiceResult) {
	f := rdpFindings(s.RDP)
	s.Quantum = &model.QuantumSummary{KeyExchange: model.QuantumVulnerable, Authentication: model.QuantumVulnerable,
		Verdict: "RDP without TLS uses classical RSA/RC4 security."}
	finishGraded(s, f, nil, nil)
}

// AssessIKE rates an IKE/IPsec responder.
func AssessIKE(s *model.ServiceResult) {
	r := s.IKE
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "ike", Title: title, Detail: detail})
	}
	if r.IKEv1AggressivePSK {
		add(model.SevHigh, "IKEv1 Aggressive Mode with pre-shared key", "The responder returns a hash of the PSK to anyone; it can be cracked offline (ike-scan / psk-crack). Disable aggressive mode or use certificates.")
	} else if r.IKEv1Aggressive {
		add(model.SevMedium, "IKEv1 Aggressive Mode enabled", "Aggressive mode exposes identities in clear text.")
	}
	if r.IKEv1MainMode {
		add(model.SevMedium, "IKEv1 enabled", "IKEv1 is deprecated (RFC 9395); migrate peers to IKEv2.")
	}
	var insecure, weak []string
	pq := []string{}
	for _, t := range r.Transforms {
		if !t.Supported || t.Type == "ikev1" {
			continue
		}
		switch t.Strength {
		case "insecure":
			insecure = append(insecure, t.Name)
		case "weak":
			weak = append(weak, t.Name)
		}
		if t.Type == "addke" {
			pq = append(pq, strings.TrimSuffix(t.Name, " (additional key exchange)"))
		}
	}
	for _, t := range r.Transforms {
		if t.Type == "ikev1" && t.Strength == "insecure" {
			insecure = append(insecure, t.Name)
		}
	}
	if len(insecure) > 0 {
		add(model.SevHigh, "Insecure IKE algorithms accepted", strings.Join(insecure, ", "))
	}
	if len(weak) > 0 {
		add(model.SevMedium, "Weak IKE algorithms accepted", strings.Join(weak, ", "))
	}
	if g := r.PreferredGroup; strings.Contains(g, "1024") || strings.Contains(g, "768") || strings.Contains(g, "1536") {
		add(model.SevHigh, "Weak preferred Diffie-Hellman group", g+" is chosen when a client offers every group.")
	}
	if r.IKEv2 && !r.Intermediate {
		add(model.SevInfo, "IKE_INTERMEDIATE not advertised", "RFC 9242 intermediate exchange is required for post-quantum additional key exchanges (RFC 9370).")
	}
	q := &model.QuantumSummary{KeyExchange: model.QuantumVulnerable, Authentication: model.QuantumVulnerable, PQAlgorithms: pq}
	if len(pq) > 0 {
		q.KeyExchange = model.QuantumHybrid
		add(model.SevOK, "Post-quantum hybrid key exchange (RFC 9370)", strings.Join(pq, ", "))
		if !contains(pq, "ML-KEM-1024") {
			add(model.SevInfo, "ML-KEM-1024 not offered", "The CIRG statement of 30 Nov 2026 recommends the highest security level each application can support.")
		}
	} else if r.IKEv2 {
		f = append(f, model.Finding{Severity: model.SevLow, Category: "quantum", Title: "No post-quantum key exchange",
			Detail: "Offer an ML-KEM additional key exchange (RFC 9370 with draft-ietf-ipsecme-ikev2-mlkem; strongSwan 6+) so recorded VPN traffic resists future quantum decryption."})
	}
	q.Verdict = quantumVerdict(q)
	s.Quantum = q
	finishGraded(s, f, nil, nil)
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// AssessDNSServer rates a DNS server.
func AssessDNSServer(s *model.ServiceResult) {
	r := s.DNS
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "dns", Title: title, Detail: detail})
	}
	switch {
	case r.OpenResolver:
		add(model.SevHigh, "Open recursive resolver", "Answers recursive queries from the Internet: abusable for DNS amplification DDoS and cache-poisoning attempts. Restrict recursion to internal clients.")
	case r.Recursive:
		add(model.SevInfo, "Recursive resolver", "Answers recursive queries from this scanner's network.")
	}
	if r.Recursive && r.Validates != nil {
		if *r.Validates {
			add(model.SevOK, "Resolver validates DNSSEC", "dnssec-failed.org was rejected with SERVFAIL.")
		} else {
			add(model.SevMedium, "Resolver does not validate DNSSEC", "Signed zones get no protection against spoofing for this resolver's clients.")
		}
	}
	if !r.TCP {
		add(model.SevMedium, "DNS over TCP not available", "RFC 7766 requires TCP support; large (DNSSEC) responses and truncation fall back to TCP.")
	}
	if !r.UDP {
		add(model.SevLow, "DNS over UDP not answered", "")
	}
	if !r.EDNS {
		add(model.SevLow, "No EDNS(0) support", "EDNS is required for DNSSEC.")
	}
	if r.Version != "" {
		add(model.SevLow, "Server version disclosed", "version.bind: "+r.Version+" — helps attackers pick exploits; hide it.")
	}
	s.Quantum = &model.QuantumSummary{Verdict: "DNS itself is unencrypted; see DNS-over-TLS (port 853) for transport security."}
	finishGraded(s, f, nil, nil)
}

// AssessDNSSEC rates a DNSSEC zone check.
func AssessDNSSEC(s *model.ServiceResult, cfg Config) {
	r := s.DNS
	var f []model.Finding
	add := func(sev model.Severity, cat, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: cat, Title: title, Detail: detail})
	}
	if !r.Signed {
		add(model.SevLow, "dnssec", "Zone is not DNSSEC-signed", "Answers can be forged (cache poisoning, on-path spoofing); DANE and CAA protection also depend on DNSSEC.")
	} else {
		dsMatch := false
		for _, d := range r.DS {
			if d.Matches {
				dsMatch = true
			}
			switch d.DigestType {
			case 1:
				add(model.SevLow, "dnssec", fmt.Sprintf("DS record %d uses a SHA-1 digest", d.Tag), "RFC 8624: SHA-1 DS digests MUST NOT be used for new delegations; publish SHA-256.")
			case 3:
				add(model.SevMedium, "dnssec", fmt.Sprintf("DS record %d uses a GOST digest", d.Tag), "Deprecated (RFC 8624).")
			}
		}
		switch {
		case len(r.DS) == 0:
			add(model.SevMedium, "dnssec", "No DS record at the parent", "The zone is signed but not delegated securely (an island of trust): validators treat it as insecure.")
		case !dsMatch:
			add(model.SevCritical, "dnssec", "DS record does not match any DNSKEY", "Validating resolvers will return SERVFAIL for the whole zone (broken chain of trust).")
		}
		invalid := 0
		for _, sg := range r.Signatures {
			if sg.Valid != nil && !*sg.Valid {
				invalid++
				add(model.SevCritical, "dnssec", fmt.Sprintf("Invalid %s signature (key tag %d)", sg.Covers, sg.Tag), sg.Error)
			}
			nb, na := sg.Inception, sg.Expiration
			opts := certinfo.Options{Now: cfg.Now, ExpiryWarnDays: orDefault(cfg.SigExpiryWarnDays, 3), ExpiryCritDays: orDefault(cfg.SigExpiryCritDays, 1)}
			for _, x := range certinfo.ExpiryFindings(fmt.Sprintf("RRSIG(%s) key %d", sg.Covers, sg.Tag), &nb, &na, opts) {
				if x.Severity != model.SevOK {
					f = append(f, x)
				}
			}
		}
		if r.Secure {
			add(model.SevOK, "dnssec", "Chain of trust validated", "DS → DNSKEY → RRSIG verified.")
		} else if dsMatch && invalid == 0 {
			add(model.SevHigh, "dnssec", "Chain of trust could not be validated", "Check signature validity periods and that the DNSKEY RRset is signed by the key the DS points to.")
		}
		for _, k := range r.Keys {
			info := dnsAlgNote(k.Algorithm)
			switch {
			case k.Strength == "insecure":
				add(model.SevHigh, "dnssec", fmt.Sprintf("Insecure DNSSEC key %d (%s %d bits)", k.Tag, k.AlgName, k.Bits), info)
			case k.Strength == "weak":
				add(model.SevMedium, "dnssec", fmt.Sprintf("Weak DNSSEC key %d (%s %d bits)", k.Tag, k.AlgName, k.Bits), info)
			}
		}
		switch r.Denial {
		case "NSEC":
			add(model.SevInfo, "dnssec", "NSEC denial of existence (zone walking possible)", "NSEC chains let anyone enumerate every name in the zone; use NSEC3 (or compact denial) if that matters.")
		case "NSEC3":
			if r.NSEC3Iter > 0 {
				sev := model.SevLow
				if r.NSEC3Iter > 100 {
					sev = model.SevMedium
				}
				add(sev, "dnssec", fmt.Sprintf("NSEC3 uses %d extra iterations", r.NSEC3Iter), "RFC 9276: iterations MUST be 0; validators may treat high counts as insecure, and they only add DoS cost.")
			}
			if r.NSEC3Salt != "" {
				add(model.SevInfo, "dnssec", "NSEC3 salt in use", "RFC 9276 recommends an empty salt.")
			}
		}
	}
	// Nameservers.
	serials := map[uint32]int{}
	for _, ns := range r.Nameservers {
		switch {
		case ns.Error != "" && !ns.UDP && !ns.TCP:
			add(model.SevMedium, "dns", "Nameserver unreachable: "+ns.Name, ns.Error)
			continue
		case !ns.TCP:
			add(model.SevMedium, "dns", "Nameserver without TCP: "+ns.Name, "RFC 7766 requires DNS over TCP.")
		}
		if ns.Recursion {
			add(model.SevMedium, "dns", "Authoritative nameserver also recurses: "+ns.Name, "Separate authoritative and recursive service; open recursion enables amplification attacks.")
		}
		if ns.Serial != 0 {
			serials[ns.Serial]++
		}
	}
	if len(serials) > 1 {
		var parts []string
		for sn, n := range serials {
			parts = append(parts, fmt.Sprintf("%d (×%d)", sn, n))
		}
		sort.Strings(parts)
		add(model.SevMedium, "dns", "Nameservers serve different SOA serials", "Zone transfers may be failing: "+strings.Join(parts, ", "))
	}
	if len(r.Nameservers) == 1 {
		add(model.SevLow, "dns", "Only one nameserver", "RFC 2182 recommends at least two, topologically separate.")
	}
	q := &model.QuantumSummary{Authentication: model.QuantumVulnerable,
		Verdict: "DNSSEC has no standardised post-quantum algorithms yet; all current algorithms (RSA, ECDSA, EdDSA) are quantum-vulnerable. Prefer ECDSAP256SHA256 or Ed25519 for agility."}
	if !r.Signed {
		q.Authentication = ""
		q.Verdict = "Zone is unsigned."
	}
	s.Quantum = q
	if len(r.Signatures) > 0 {
		earliest := r.Signatures[0]
		for _, sg := range r.Signatures {
			if sg.Expiration.Before(earliest.Expiration) {
				earliest = sg
			}
		}
		e, d := earliest.Expiration, earliest.DaysLeft
		s.CertExpiry, s.CertDaysLeft = &e, &d
	}
	finishGraded(s, f, nil, nil)
}

func dnsAlgNote(a int) string {
	m := map[int]string{1: "RFC 8624: MUST NOT", 3: "RFC 8624: MUST NOT", 5: "SHA-1 based; RFC 8624: NOT RECOMMENDED", 6: "RFC 8624: MUST NOT",
		7: "SHA-1 based; RFC 8624: NOT RECOMMENDED", 12: "RFC 8624: MUST NOT"}
	if n, ok := m[a]; ok {
		return n + ". Roll over to ECDSAP256SHA256 (13) or Ed25519 (15)."
	}
	return "Use at least 2048-bit RSA, or switch to ECDSAP256SHA256 (13) / Ed25519 (15)."
}

func orDefault(v, d int) int {
	if v <= 0 {
		return d
	}
	return v
}

// AssessSMB rates an SMB server.
func AssessSMB(s *model.ServiceResult) {
	r := s.SMB
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "smb", Title: title, Detail: detail})
	}
	if r.SMB1 {
		add(model.SevHigh, "SMBv1 enabled", "SMB 1 is deprecated, unencrypted and the vector of EternalBlue/WannaCry (CVE-2017-0144); disable it (Windows has done so by default since 2017).")
	}
	switch {
	case !r.SigningEnabled && !r.SigningRequired:
		add(model.SevHigh, "SMB signing disabled", "Without signing, sessions can be tampered with and NTLM authentication relayed.")
	case !r.SigningRequired:
		add(model.SevMedium, "SMB signing not required", "Clients may connect unsigned, enabling NTLM relay attacks (e.g. ntlmrelayx). Require signing (enabled by default for all connections since Windows 11 24H2 / Server 2025).")
	default:
		f = append(f, model.Finding{Severity: model.SevOK, Category: "smb", Title: "SMB signing required"})
	}
	best := ""
	for _, d := range r.Dialects {
		if d.Supported && d.Code != 0 {
			best = d.Name
		}
	}
	switch {
	case best == "" && r.SMB1:
		add(model.SevHigh, "Only SMB 1 supported", "")
	case best == "SMB 2.0.2" || best == "SMB 2.1":
		add(model.SevMedium, "No SMB 3.x support", "SMB 2 has no encryption; data travels in clear text.")
	case best != "SMB 3.1.1" && best != "":
		add(model.SevLow, "SMB 3.1.1 not supported", "3.1.1 adds pre-authentication integrity (downgrade protection) and AES-GCM.")
	}
	if len(r.Ciphers) > 0 {
		has := func(c string) bool { return contains(r.Ciphers, c) }
		if !has("AES-256-GCM") && !has("AES-128-GCM") {
			add(model.SevLow, "Only AES-CCM encryption offered", "AES-GCM is faster and preferred.")
		}
		if !has("AES-256-GCM") && !has("AES-256-CCM") {
			add(model.SevInfo, "No 256-bit SMB encryption", "AES-256-GCM (Windows Server 2022+) gives the largest margin, including against Grover's algorithm.")
		}
	}
	if contains(r.AuthMechanisms, "NTLMSSP") {
		add(model.SevInfo, "NTLM authentication offered", "NTLM is vulnerable to relay and offline cracking; prefer Kerberos and restrict NTLM where possible.")
	}
	if r.NetBIOSComputer != "" || r.DNSDomain != "" {
		add(model.SevInfo, "Host details disclosed without authentication",
			fmt.Sprintf("NTLM challenge reveals computer %s, domain %s (%s), OS %s.", r.NetBIOSComputer, r.NetBIOSDomain, r.DNSDomain, r.OSVersion))
	}
	if strings.HasPrefix(r.OSVersion, "5.") || strings.HasPrefix(r.OSVersion, "6.0") || strings.HasPrefix(r.OSVersion, "6.1") || strings.HasPrefix(r.OSVersion, "6.2") || strings.HasPrefix(r.OSVersion, "6.3") {
		add(model.SevHigh, "End-of-life Windows version", r.OSVersion+" no longer receives security updates.")
	}
	s.Quantum = &model.QuantumSummary{Verdict: "SMB 3 encryption keys come from Kerberos or NTLM session keys; there is no post-quantum key exchange. AES-256 is considered quantum-resistant."}
	finishGraded(s, f, nil, nil)
}

// AssessKerberos rates a KDC.
func AssessKerberos(s *model.ServiceResult) {
	r := s.KRB
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "kerberos", Title: title, Detail: detail})
	}
	if r.PreauthRequired != nil && !*r.PreauthRequired {
		add(model.SevHigh, "Kerberos pre-authentication not required (AS-REP roastable)",
			"The KDC issued an AS-REP for "+r.Principal+" without proof of the password; its encrypted part can be cracked offline. Enable pre-authentication (clear DONT_REQ_PREAUTH).")
	}
	var des, rc4, sha2 []string
	for _, e := range r.Etypes {
		if !e.Supported {
			continue
		}
		switch {
		case e.Strength == "insecure":
			des = append(des, e.Name)
		case e.ID == 23 || e.ID == 16:
			rc4 = append(rc4, e.Name)
		case e.ID == 19 || e.ID == 20:
			sha2 = append(sha2, e.Name)
		}
	}
	if len(des) > 0 {
		add(model.SevHigh, "DES Kerberos encryption types accepted", strings.Join(des, ", ")+" (RFC 6649 deprecates single DES).")
	}
	if len(rc4) > 0 {
		add(model.SevMedium, "RC4/3DES Kerberos encryption types accepted", strings.Join(rc4, ", ")+": deprecated by RFC 8429; RC4 tickets make Kerberoasting much faster. Allow AES only.")
	}
	if len(r.Etypes) > 0 && len(sha2) == 0 {
		add(model.SevInfo, "AES-SHA2 encryption types not offered", "aes256-cts-hmac-sha384-192 (RFC 8009) replaces the SHA-1 based AES etypes.")
	}
	if d, err := time.ParseDuration(r.ClockSkew); err == nil && (d > 5*time.Minute || d < -5*time.Minute) {
		add(model.SevMedium, "KDC clock skew over 5 minutes", "Skew of "+r.ClockSkew+" relative to this scanner; Kerberos rejects tickets outside the allowed skew (check NTP).")
	}
	if r.Error != "" {
		add(model.SevInfo, "Kerberos probe incomplete", r.Error)
	}
	s.Quantum = &model.QuantumSummary{Verdict: "Kerberos uses symmetric keys derived from passwords; AES-256 is considered quantum-resistant, but PKINIT (smart-card logon) relies on classical RSA/DH."}
	finishGraded(s, f, nil, nil)
}

// AssessSNMP rates an SNMP agent.
func AssessSNMP(s *model.ServiceResult) {
	r := s.SNMP
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "snmp", Title: title, Detail: detail})
	}
	for _, v := range []struct {
		name string
		list []string
	}{{"SNMPv1", r.V1Communities}, {"SNMPv2c", r.V2cCommunities}} {
		if len(v.list) == 0 {
			continue
		}
		detail := "Community string(s) " + strings.Join(quote(v.list), ", ") + " grant read access; communities travel in clear text and the MIB exposes configuration, interfaces and routing details. Disable " + v.name + " or restrict it by ACL, and use SNMPv3 with authPriv."
		add(model.SevHigh, v.name+" read access with community "+strings.Join(quote(v.list), ", "), detail)
	}
	if !r.V3 && (len(r.V1Communities) > 0 || len(r.V2cCommunities) > 0) {
		add(model.SevMedium, "SNMPv3 not available", "Only community-based SNMP answered; SNMPv3 (USM) adds authentication and encryption.")
	}
	if r.V3 {
		add(model.SevInfo, "SNMPv3 enabled (auth/priv algorithms not verifiable)", "Unauthenticated discovery cannot reveal whether users are configured with MD5/SHA-1 and DES (weak) or SHA-2 (RFC 7860) and AES (RFC 3826). Check the agent configuration.")
		if r.EngineFormat == "MAC" || r.EngineFormat == "IPv4" || r.EngineFormat == "IPv6" {
			add(model.SevInfo, "SNMPv3 engine ID discloses a "+r.EngineFormat+" address", r.EngineEnterprise+" engine, "+r.EngineData+".")
		}
	}
	if r.SysDescr != "" {
		add(model.SevInfo, "System description disclosed", r.SysDescr)
	}
	s.Quantum = &model.QuantumSummary{Verdict: "SNMPv3 uses symmetric (pre-shared) keys; with AES and SHA-2 it is not exposed to Shor's algorithm. Community strings offer no cryptographic protection."}
	finishGraded(s, f, nil, nil)
}

func quote(l []string) []string {
	out := make([]string, len(l))
	for i, x := range l {
		out[i] = "\"" + x + "\""
	}
	return out
}

func openVPNFindings(r *model.OpenVPNResult) []model.Finding {
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "openvpn", Title: title, Detail: detail})
	}
	switch {
	case r.Responded:
		add(model.SevMedium, "OpenVPN control channel not HMAC-protected", "The server answered an unauthenticated reset over "+strings.ToUpper(r.Transport)+", so anyone can reach its TLS stack and probe it. Enable tls-crypt (or tls-crypt-v2 / tls-auth) so packets without the shared HMAC key are dropped — this mitigates DoS, scanning and TLS-implementation attacks.")
	case r.HMACFirewall:
		add(model.SevOK, "No answer to unauthenticated OpenVPN reset", "Consistent with tls-auth / tls-crypt protecting the control channel (or a filtered port); its TLS cannot be analysed without the key.")
	}
	add(model.SevInfo, "OpenVPN data-channel ciphers not visible", "data-ciphers are negotiated after authentication; make sure they are AES-256-GCM / CHACHA20-POLY1305 and that BF-CBC and other 64-bit ciphers are not allowed.")
	return f
}

// AssessOpenVPNOnly grades an OpenVPN server whose TLS could not be scanned.
func AssessOpenVPNOnly(s *model.ServiceResult) {
	s.Quantum = &model.QuantumSummary{Verdict: "OpenVPN negotiates keys with classical TLS (EC)DHE; there is no post-quantum key exchange today (tls-crypt's pre-shared key adds a symmetric layer)."}
	finishGraded(s, openVPNFindings(s.OpenVPN), nil, nil)
}

// AssessWireGuard rates a WireGuard endpoint.
func AssessWireGuard(s *model.ServiceResult) {
	r := s.WireGuard
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "wireguard", Title: title, Detail: detail})
	}
	switch r.State {
	case "closed":
		add(model.SevInfo, "WireGuard port closed", "The host answered ICMP port unreachable: nothing listens on this UDP port.")
	case "open|filtered":
		add(model.SevInfo, "WireGuard silent to unauthenticated probes (open or filtered)", "WireGuard never answers senders that are not configured peers, so its presence cannot be confirmed without a client configuration (--wg-config). This silence is by design and hides the service from scanners.")
	case "handshake ok":
		add(model.SevOK, "WireGuard handshake verified", "The server answered with a handshake response that authenticates against its configured public key"+map[bool]string{true: " and the preshared key.", false: "."}[r.PSK])
	case "bad response":
		add(model.SevHigh, "WireGuard handshake response does not authenticate", "The server answered, but not with the expected static key or preshared key: check the configuration, or the endpoint is not the server you expect. "+r.Error)
	case "no response":
		add(model.SevMedium, "No WireGuard handshake response", "The server ignored the handshake from the configured peer: the client key is not an allowed peer, the server public key is wrong, or the port is filtered.")
	}
	if r.CookieReply {
		add(model.SevInfo, "WireGuard cookie reply (server under load)", "The server asked for a cookie round trip, its DoS mitigation.")
	}
	q := &model.QuantumSummary{KeyExchange: model.QuantumVulnerable, Authentication: model.QuantumVulnerable}
	switch {
	case r.Authenticated && r.PSK:
		q.KeyExchange = model.QuantumHybrid
		q.Verdict = "The Noise IK handshake uses X25519, which Shor's algorithm breaks, but this peer mixes in a 256-bit preshared key: recorded traffic stays confidential as long as the PSK is secret. Rotate it (e.g. with Rosenpass, which derives post-quantum PSKs)."
		add(model.SevOK, "WireGuard preshared key in use (post-quantum mitigation)", "The PSK adds a symmetric secret to the handshake, protecting recorded traffic from a future quantum computer.")
	case r.Authenticated:
		q.Verdict = "The Noise IK handshake uses X25519 only; recorded traffic could be decrypted by a future quantum computer (harvest-now-decrypt-later)."
		add(model.SevLow, "WireGuard without a preshared key", "WireGuard's only post-quantum protection is the optional PresharedKey. Set one per peer, ideally rotated by Rosenpass.")
	default:
		q.Verdict = "WireGuard's handshake is X25519 (quantum-vulnerable) unless each peer uses a preshared key; this cannot be seen from outside."
	}
	s.Quantum = q
	finishGraded(s, f, nil, nil)
	if r.State == "open|filtered" {
		s.Grade, s.GradeIfTrusted, s.GradeCaps = "", "", nil // nothing could be observed
	}
}

func quicFindings(r *model.QUICResult) []model.Finding {
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "quic", Title: title, Detail: detail})
	}
	var drafts, gquic []string
	v2 := false
	for _, v := range r.Versions {
		switch {
		case strings.HasPrefix(v, "draft-"):
			drafts = append(drafts, v)
		case strings.HasPrefix(v, "Google QUIC"):
			gquic = append(gquic, v)
		case strings.HasPrefix(v, "QUIC v2"):
			v2 = true
		}
	}
	if len(gquic) > 0 {
		add(model.SevMedium, "Legacy Google QUIC versions offered", strings.Join(gquic, ", ")+": pre-standard gQUIC with its own, unmaintained crypto handshake (QUIC crypto). Disable it.")
	}
	if len(drafts) > 0 {
		add(model.SevLow, "QUIC draft versions offered", strings.Join(drafts, ", ")+": pre-RFC versions, no longer needed by any current client.")
	}
	if v2 {
		add(model.SevInfo, "QUIC v2 supported", "RFC 9369.")
	}
	if r.Retry {
		add(model.SevInfo, "Address validation with Retry", "The server sends a Retry before the handshake, which limits reflection and amplification attacks at the cost of one round trip.")
	}
	if r.Error != "" {
		add(model.SevMedium, "QUIC handshake failed", r.Error)
	}
	return f
}

// AssessQUICOnly grades a QUIC endpoint whose TLS could not be analysed.
func AssessQUICOnly(s *model.ServiceResult) {
	s.Quantum = &model.QuantumSummary{Verdict: "QUIC uses TLS 1.3; post-quantum readiness depends on the key-exchange groups, which could not be determined."}
	finishGraded(s, quicFindings(s.QUIC), nil, nil)
}

func ntsFindings(r *model.NTSResult, t *model.TLSResult) []model.Finding {
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "nts", Title: title, Detail: detail})
	}
	if r.Error != "" {
		add(model.SevHigh, "NTS-KE exchange failed", r.Error+". Clients cannot obtain NTS keys and cookies; they will fall back to unauthenticated NTP or fail.")
		return f
	}
	if r.Cookies == 0 {
		add(model.SevHigh, "NTS-KE issued no cookies", "Without cookies a client cannot send authenticated NTP requests.")
	} else if r.Cookies < 8 {
		add(model.SevLow, fmt.Sprintf("NTS-KE issued only %d cookies", r.Cookies), "RFC 8915 recommends eight, so a client can keep querying while packets are lost without re-running key establishment.")
	}
	if len(r.AEADSupported) > 0 && !slices.Contains(r.AEADSupported, "AEAD_AES_SIV_CMAC_256") {
		add(model.SevMedium, "Mandatory AEAD_AES_SIV_CMAC_256 not supported", "RFC 8915 §5.1 requires it; clients that only implement it cannot connect. Accepted: "+strings.Join(r.AEADSupported, ", ")+".")
	}
	if r.NTPServer != "" || r.NTPPort != 0 {
		add(model.SevInfo, "NTS-KE redirects NTP to another server or port", fmt.Sprintf("NTP server %q, port %d.", r.NTPServer, r.NTPPort))
	}
	if r.Warning != "" {
		add(model.SevLow, "NTS-KE warning record", r.Warning)
	}
	if t != nil {
		for _, p := range t.Protocols {
			if p.Supported && p.Version < 0x0304 {
				add(model.SevMedium, "NTS-KE accepts "+p.Name, "RFC 8915 §3 requires TLS 1.3 or later for NTS-KE.")
			}
		}
	}
	if len(f) == 0 {
		add(model.SevOK, "NTS-KE works", fmt.Sprintf("%s negotiated, %d cookies of %d bytes issued.", r.AEAD, r.Cookies, r.CookieSize))
	}
	return f
}

// AssessNTSOnly grades an NTS-KE server whose TLS could not be analysed.
func AssessNTSOnly(s *model.ServiceResult) {
	s.Quantum = &model.QuantumSummary{Verdict: "NTS-KE keys are exported from TLS 1.3; post-quantum readiness depends on its key exchange, which could not be determined."}
	finishGraded(s, ntsFindings(s.NTS, nil), nil, nil)
}

// AssessIPMI rates what an IPMI BMC advertises without authentication.
func AssessIPMI(s *model.ServiceResult) {
	r := s.IPMI
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "ipmi", Title: title, Detail: detail})
	}
	add(model.SevMedium, "IPMI reachable on the network", "A BMC has full control of the server (power, console, firmware). Keep IPMI on an isolated management network or VPN and never expose UDP 623 to untrusted networks.")
	if r.IPMI20 {
		add(model.SevHigh, "IPMI 2.0 RAKP exposes password hashes (CVE-2013-4786)", "By protocol design, a BMC sends a salted HMAC of a user's password to anyone who asks for a session with a valid user name, allowing offline cracking. It cannot be fixed by configuration: restrict network access, use long random BMC passwords, and disable unused accounts. (Not tested; this follows from IPMI 2.0 being enabled.)")
		add(model.SevInfo, "Verify that IPMI cipher suite 0 is disabled", "Cipher suite 0 accepts any password on many BMCs (CVE-2013-4782 and vendor variants). It is not tested here, because testing requires an authentication attempt; check the BMC configuration (e.g. ipmitool lan print, 'Cipher Suite Priv Max').")
	}
	if r.AnonymousLogin {
		add(model.SevHigh, "IPMI anonymous login enabled", "The BMC accepts a login with a null user name and null password. Disable it.")
	}
	if r.NullUsers {
		add(model.SevHigh, "IPMI null user names enabled", "Accounts with an empty user name are allowed. Remove or disable them.")
	}
	for _, a := range r.AuthTypes {
		switch a {
		case "none":
			add(model.SevHigh, "IPMI 1.5 authentication type 'none' offered", "IPMI 1.5 sessions can be opened without any authentication code.")
		case "password":
			add(model.SevHigh, "IPMI 1.5 straight-password authentication offered", "The password travels in clear text.")
		case "MD2":
			add(model.SevMedium, "IPMI 1.5 MD2 authentication offered", "MD2 is obsolete.")
		case "MD5":
			add(model.SevMedium, "IPMI 1.5 MD5 authentication offered", "IPMI 1.5 has no integrity for most messages and uses MD5; prefer IPMI 2.0 only, behind network restrictions.")
		}
	}
	if r.PerMessageAuthDisabled {
		add(model.SevMedium, "IPMI per-message authentication disabled", "IPMI 1.5 session messages after login are not authenticated and can be spoofed.")
	}
	if r.UserAuthDisabled {
		add(model.SevMedium, "IPMI user-level authentication disabled", "User-level commands are accepted without authentication.")
	}
	if r.IPMI20 && !r.KGSet {
		add(model.SevLow, "IPMI BMC key (KG) not set", "Without a KG key, the RMCP+ session keys depend only on the user password.")
	}
	if r.Vendor != "" {
		add(model.SevInfo, "BMC vendor: "+r.Vendor, fmt.Sprintf("IANA enterprise number %d.", r.OEMID))
	}
	s.Quantum = &model.QuantumSummary{Verdict: "IPMI 2.0 (RMCP+) uses password-derived HMAC-SHA1/SHA256 and AES-128 keys; there is no public-key exchange to break, but the scheme's weakness is offline password cracking."}
	finishGraded(s, f, nil, nil)
}

// AssessVNC rates the security types a VNC server offers.
func AssessVNC(s *model.ServiceResult) {
	r := s.VNC
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "vnc", Title: title, Detail: detail})
	}
	by := map[string][]string{}
	for _, t := range r.Security {
		by[t.Rating] = append(by[t.Rating], t.Name)
	}
	if l := by[vncscan.NoAuth]; len(l) > 0 {
		add(model.SevCritical, "VNC without authentication", strings.Join(l, ", ")+": anyone who can reach the port gets the desktop. Require a password and TLS.")
	}
	if l := by[vncscan.Cleartext]; len(l) > 0 {
		add(model.SevHigh, "Unencrypted VNC security types offered", strings.Join(l, ", ")+": the session (screen and keystrokes) is not encrypted, and classic VNC authentication uses DES with passwords truncated to 8 characters, open to offline cracking from a captured challenge. Use VeNCrypt X509* types or tunnel VNC over SSH or a VPN.")
	}
	if l := by[vncscan.AnonTLS]; len(l) > 0 {
		add(model.SevMedium, "VNC over anonymous TLS", strings.Join(l, ", ")+": the session is encrypted but the server is not authenticated, so a man in the middle can intercept it. Prefer X509 types with a trusted certificate.")
	}
	if l := by[vncscan.Proprietary]; len(l) > 0 {
		add(model.SevLow, "Proprietary VNC encryption", strings.Join(l, ", ")+": vendor-specific schemes; Apple DH and UltraVNC MS-Logon II use small Diffie-Hellman groups.")
	}
	if l := by[vncscan.CertTLS]; len(l) > 0 && len(by[vncscan.NoAuth])+len(by[vncscan.Cleartext]) == 0 {
		add(model.SevOK, "VNC with certificate-authenticated TLS", strings.Join(l, ", ")+".")
	}
	if r.Version == "3.3" {
		add(model.SevLow, "Old RFB protocol 3.3", "The server cannot offer a choice of security types.")
	}
	if r.Error != "" {
		add(model.SevInfo, "VNC server refused the connection", r.Error)
	}
	add(model.SevInfo, "VNC exposed on the network", "Remote desktop services are a common entry point; restrict access to a VPN or management network.")
	s.Quantum = &model.QuantumSummary{Verdict: "VNC has no post-quantum options; tunnel it over SSH or a VPN with a hybrid key exchange."}
	finishGraded(s, f, nil, nil)
}

func ldapFindings(r *model.LDAPResult, tlsOK bool) []model.Finding {
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "ldap", Title: title, Detail: detail})
	}
	if !r.OverTLS && !tlsOK {
		add(model.SevHigh, "LDAP without StartTLS", "The server does not offer or complete StartTLS, so binds (passwords) and directory data travel in clear text unless LDAPS (636) is used.")
	}
	if slices.Contains(r.Versions, "LDAPv2") {
		add(model.SevLow, "LDAPv2 supported", "LDAPv2 is historic (RFC 3494) and lacks StartTLS and SASL security layers.")
	}
	for _, m := range r.SASLMechanisms {
		switch strings.ToUpper(m) {
		case "PLAIN", "LOGIN":
			if !r.OverTLS {
				add(model.SevLow, "SASL "+strings.ToUpper(m)+" offered on a clear-text port", "Clients must use StartTLS before this mechanism, or the password is sent in the clear.")
			}
		case "DIGEST-MD5", "CRAM-MD5":
			add(model.SevLow, "SASL "+strings.ToUpper(m)+" offered", "Deprecated (RFC 6331 / MD5-based); prefer SCRAM-SHA-256, GSSAPI or EXTERNAL over TLS.")
		}
	}
	switch {
	case r.AnonymousBind == "accepted" && !r.OverTLS:
		add(model.SevInfo, "Anonymous simple bind accepted on a clear-text port", "Anonymous binds are allowed (RFC 4513). This does not show whether authenticated simple binds without TLS are refused.")
	case strings.HasPrefix(r.AnonymousBind, "strongerAuthRequired") || strings.HasPrefix(r.AnonymousBind, "confidentialityRequired"):
		add(model.SevOK, "Clear-text simple binds refused", "The server answered the anonymous bind with "+r.AnonymousBind+", consistent with LDAP signing / TLS being required.")
	}
	if r.ActiveDirectory {
		add(model.SevInfo, "Verify LDAP signing and channel binding are enforced (Active Directory)", "Enforcement cannot be verified without credentials. Set 'Domain controller: LDAP server signing requirements' to Require signing and LdapEnforceChannelBinding=2 (ADV190023); Windows Server 2025 enforces signing by default on new domains.")
		for _, l := range []struct{ what, v string }{{"Domain", r.DomainLevel}, {"Forest", r.ForestLevel}} {
			n := ldapscan.ADLevelNumber(l.v)
			switch {
			case n >= 0 && n <= 4:
				add(model.SevMedium, "Active Directory "+strings.ToLower(l.what)+" functional level "+l.v, "Functional levels below 2012 keep legacy behaviour (e.g. no Kerberos armoring or Protected Users protections); raise them to Windows Server 2016 or later.")
			case n == 5 || n == 6:
				add(model.SevLow, "Active Directory "+strings.ToLower(l.what)+" functional level "+l.v, "Windows Server 2012/2012 R2 are out of support; raise the functional level to 2016 or later.")
			}
		}
	}
	if r.DNSHostName != "" || len(r.NamingContexts) > 0 {
		add(model.SevInfo, "Directory details readable anonymously (root DSE)", strings.TrimSpace(r.DNSHostName+" "+strings.Join(r.NamingContexts, "; ")))
	}
	return f
}

// AssessLDAPOnly grades an LDAP server whose TLS could not be analysed.
func AssessLDAPOnly(s *model.ServiceResult) {
	s.Quantum = &model.QuantumSummary{Verdict: "Without TLS, LDAP traffic has no cryptographic protection at all."}
	finishGraded(s, ldapFindings(s.LDAP, false), nil, nil)
}

func mssqlFindings(r *model.MSSQLResult, t *model.TLSResult) []model.Finding {
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "mssql", Title: title, Detail: detail})
	}
	switch {
	case r.StrictOnly:
		add(model.SevOK, "SQL Server enforces strict (TDS 8.0) encryption", "Connections start with TLS, like HTTPS; the PRELOGIN and login are never sent in clear text.")
	case r.EncryptionCode == mssqlscan.EncryptNotSup:
		add(model.SevCritical, "SQL Server does not support encryption", "Logins (passwords) and all data travel in clear text. Install a certificate and enable encryption.")
	case r.EncryptionCode == mssqlscan.EncryptOff:
		add(model.SevHigh, "SQL Server does not force encryption", "Unless a client asks for encryption, only the login packet is encrypted and all query data travels in clear text. Set 'Force Encryption' (or Force Strict Encryption on SQL Server 2022+).")
	case r.EncryptionCode == mssqlscan.EncryptReq:
		add(model.SevOK, "SQL Server forces encryption", "Every connection is encrypted (ENCRYPT_REQ).")
	}
	if !r.StrictOnly && r.TDS8 {
		add(model.SevInfo, "TDS 8.0 strict encryption available", "Clients can use Encrypt=Strict; enable 'Force Strict Encryption' once all clients support it.")
	} else if !r.TDS8 && r.Major >= 16 {
		add(model.SevLow, "TDS 8.0 strict encryption not available", "SQL Server 2022+ supports TLS-first connections (Encrypt=Strict), which also allow TLS 1.3.")
	}
	switch {
	case r.Major > 0 && r.Major <= 13:
		add(model.SevHigh, "End-of-life SQL Server version", r.Product+" ("+r.Version+") no longer receives security updates.")
	case r.Major == 14:
		add(model.SevLow, "SQL Server 2017 nearing end of support", "Extended support ends in October 2027.")
	}
	if t != nil {
		for _, ch := range t.Chains {
			if len(ch) > 0 && strings.Contains(ch[0].Subject, "SSL_Self_Signed_Fallback") {
				add(model.SevHigh, "SQL Server uses its auto-generated fallback certificate", "No certificate is configured, so SQL Server made a self-signed one at start-up. Clients cannot authenticate the server (TrustServerCertificate=true is then common), enabling man-in-the-middle attacks.")
				break
			}
		}
	}
	return f
}

// AssessMSSQLOnly grades a SQL Server whose TLS could not be analysed.
func AssessMSSQLOnly(s *model.ServiceResult) {
	s.Quantum = &model.QuantumSummary{Verdict: "SQL Server's TLS (Schannel) has no post-quantum key exchange yet."}
	finishGraded(s, mssqlFindings(s.MSSQL, nil), nil, nil)
}

func radsecFindings(r *model.RadSecResult, t *model.TLSResult) []model.Finding {
	var f []model.Finding
	add := func(sev model.Severity, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: "radsec", Title: title, Detail: detail})
	}
	if r.ClientCertRequested {
		detail := "Mutual TLS as RFC 6614 requires."
		if len(r.AcceptableCAs) > 0 {
			detail += " Accepted client-certificate CAs: " + strings.Join(r.AcceptableCAs, "; ") + "."
		}
		add(model.SevOK, "RadSec requires a client certificate", detail)
	} else if r.Error == "" {
		add(model.SevHigh, "RadSec does not request a client certificate", "RFC 6614 requires mutual authentication; without it any TLS client can reach the RADIUS service (unless TLS-PSK is used).")
	}
	if r.RADIUS11 {
		add(model.SevOK, "RADIUS/1.1 supported", "ALPN radius/1.1 (RFC 9765) removes the MD5-based authenticators and shared-secret obfuscation inside the TLS tunnel.")
	} else {
		add(model.SevInfo, "RADIUS/1.1 not supported", "Inside the tunnel RADIUS still uses MD5-based authenticators; RFC 9765 (ALPN radius/1.1) removes them.")
	}
	if t != nil {
		for _, p := range t.Protocols {
			if p.Supported && p.Version < 0x0303 {
				add(model.SevMedium, "RadSec accepts "+p.Name, "RADIUS/TLS implementations must use TLS 1.2 or later (RFC 9765 / RFC 6614bis).")
			}
		}
	}
	if r.Error != "" {
		add(model.SevMedium, "RadSec probe incomplete", r.Error)
	}
	return f
}

// AssessRadSecOnly grades a RadSec server whose TLS could not be analysed.
func AssessRadSecOnly(s *model.ServiceResult) {
	s.Quantum = &model.QuantumSummary{Verdict: "RadSec's protection is its TLS; its key exchange could not be determined."}
	finishGraded(s, radsecFindings(s.RadSec, nil), nil, nil)
}

// databaseFindings rates MongoDB / Redis transport security and access.
func databaseFindings(s *model.ServiceResult) []model.Finding {
	var f []model.Finding
	add := func(sev model.Severity, cat, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: cat, Title: title, Detail: detail})
	}
	if m := s.MongoDB; m != nil {
		if m.AuthRequired != nil && !*m.AuthRequired || m.PlainAuthRequired != nil && !*m.PlainAuthRequired {
			add(model.SevCritical, "mongodb", "MongoDB without authentication", fmt.Sprintf("An unauthenticated client could list the databases (%d). Enable access control (security.authorization: enabled) and create users.", m.Databases))
		} else if m.AuthRequired != nil {
			add(model.SevOK, "mongodb", "MongoDB requires authentication", "listDatabases was refused without credentials ("+m.AuthError+").")
		}
		switch {
		case !m.TLS:
			add(model.SevHigh, "mongodb", "MongoDB without TLS", "Queries and documents travel in clear text (SCRAM protects the password itself, not the session). Set net.tls.mode: requireTLS.")
		case m.Plaintext:
			add(model.SevMedium, "mongodb", "MongoDB also accepts unencrypted connections", "TLS is offered but not required (allowTLS/preferTLS). Set net.tls.mode: requireTLS.")
		default:
			add(model.SevOK, "mongodb", "MongoDB requires TLS", "Unencrypted connections are refused.")
		}
		if m.ClientCertRequested {
			add(model.SevInfo, "mongodb", "MongoDB requests client certificates", "X.509 client authentication / tls.CAFile is configured.")
		}
		switch v := m.MaxWireVersion; {
		case v > 0 && v < 17:
			add(model.SevHigh, "mongodb", "End-of-life MongoDB version ("+m.Version+")", "Releases before 6.0 no longer receive security fixes.")
		case v >= 17 && v < 25:
			add(model.SevMedium, "mongodb", "Outdated MongoDB version ("+m.Version+")", "MongoDB 6.0 reached end of life in July 2025 and 7.0 in August 2026; upgrade to 8.0.")
		}
		if len(m.Compression) > 0 {
			add(model.SevInfo, "mongodb", "Wire compression offered", strings.Join(m.Compression, ", ")+": compression of TLS traffic that mixes secrets with attacker-influenced data can leak them (CRIME-style).")
		}
	}
	if rd := s.Redis; rd != nil {
		name := "Redis"
		if rd.Server == "Valkey" {
			name = "Valkey"
		}
		switch {
		case rd.AuthRequired != nil && !*rd.AuthRequired && !rd.ClientCertRequested:
			add(model.SevCritical, "redis", name+" without authentication", "PING succeeded without credentials: anyone who can reach the port can read and modify all data (and often execute code via CONFIG/MODULE). Set requirepass or ACL users, and bind to private interfaces.")
		case rd.AuthRequired != nil && !*rd.AuthRequired:
			add(model.SevMedium, "redis", name+" without a password (client certificate required)", "Access is controlled only by the TLS client certificate; add ACL users for defence in depth.")
		case rd.AuthRequired != nil:
			add(model.SevOK, "redis", name+" requires authentication", rd.Reply)
		}
		if rd.ProtectedMode {
			add(model.SevInfo, "redis", name+" in protected mode", "The server refuses remote clients because no password is set; it is not usable remotely, but enabling remote access without a password would expose it.")
		}
		switch {
		case !rd.TLS:
			add(model.SevHigh, "redis", name+" without TLS", "AUTH passwords and all data travel in clear text. Configure tls-port and disable the plain port (port 0).")
		case rd.Plaintext:
			add(model.SevMedium, "redis", name+" also accepts unencrypted connections", "Disable the plain port (port 0) so only TLS is used.")
		default:
			add(model.SevOK, "redis", name+" requires TLS", "Unencrypted connections are refused.")
		}
		if rd.TLS && !rd.ClientCertRequested {
			add(model.SevLow, "redis", name+" TLS without client certificates", "tls-auth-clients is off; clients are authenticated only by password.")
		}
		if rd.Version != "" {
			if major, _ := strconv.Atoi(strings.SplitN(rd.Version, ".", 2)[0]); rd.Server == "Redis" && major > 0 && major < 6 {
				add(model.SevHigh, "redis", "Redis "+rd.Version+" is end of life", "Redis before 6.0 has no TLS or ACL support and no security fixes.")
			}
		}
	}
	return f
}

// AssessDatabaseOnly grades MongoDB / Redis without a TLS analysis.
func AssessDatabaseOnly(s *model.ServiceResult) {
	s.Quantum = &model.QuantumSummary{Verdict: "Without TLS the connection has no cryptographic protection."}
	finishGraded(s, databaseFindings(s), nil, nil)
}

// servedChain parses the first served chain of a TLS result.
func servedChain(t *model.TLSResult) []*x509.Certificate {
	if t == nil || len(t.Chains) == 0 {
		return nil
	}
	var out []*x509.Certificate
	for _, ci := range t.Chains[0] {
		blk, _ := pem.Decode([]byte(ci.PEM))
		if blk == nil {
			return out
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return out
		}
		out = append(out, c)
	}
	return out
}

func isMailPort(p int) bool { return p == 25 || p == 465 || p == 587 }

// caaDANEFindings rates the CAA and TLSA records next to a served chain.
func caaDANEFindings(s *model.ServiceResult) []model.Finding {
	var f []model.Finding
	add := func(sev model.Severity, cat, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: cat, Title: title, Detail: detail})
	}
	chain := servedChain(s.TLS)
	if c := s.CAA; c != nil && c.Error == "" && len(chain) > 0 {
		if !c.Found {
			add(model.SevLow, "caa", "No CAA record", "Any public CA may issue certificates for "+c.Name+". Publish CAA records (RFC 8659) naming the CAs you use, e.g. 0 issue \"letsencrypt.org\".")
		} else {
			leaf := chain[0]
			wildcard := false
			for _, n := range leaf.DNSNames {
				if strings.HasPrefix(n, "*.") {
					wildcard = true
				}
			}
			c.IssuerDomains = dnsscan.CADomains(chain)
			var recs []string
			hasIodef, unknownCrit := false, ""
			for _, r := range c.Records {
				recs = append(recs, fmt.Sprintf("%s %q", r.Tag, r.Value))
				switch r.Tag {
				case "iodef":
					hasIodef = true
				case "issue", "issuewild", "issuemail", "issuevmc", "contactemail", "contactphone":
				default:
					if r.Critical {
						unknownCrit = r.Tag
					}
				}
			}
			if len(c.IssuerDomains) == 0 {
				add(model.SevInfo, "caa", "CAA present; issuing CA not recognised", "Could not map the issuer to a CAA identifier. Records at "+c.FoundAt+": "+strings.Join(recs, "; ")+".")
			} else {
				ok := dnsscan.CAAAuthorizes(c, c.IssuerDomains, wildcard)
				c.Authorized = &ok
				if ok {
					add(model.SevOK, "caa", "CAA authorizes the issuing CA", c.IssuerDomains[0]+" is allowed at "+c.FoundAt+".")
				} else {
					what := "issue"
					if wildcard {
						what = "issue/issuewild"
					}
					add(model.SevMedium, "caa", "CAA does not authorize the issuing CA", "The certificate comes from "+c.IssuerDomains[0]+", but the "+what+" records at "+c.FoundAt+" ("+strings.Join(recs, "; ")+") do not allow it: renewal at this CA will fail. Add the CA or move to an allowed one.")
				}
			}
			if unknownCrit != "" {
				add(model.SevMedium, "caa", "CAA has an unknown critical tag ("+unknownCrit+")", "CAs must refuse to issue when they do not understand a critical property.")
			}
			if !hasIodef {
				add(model.SevInfo, "caa", "No CAA iodef contact", "An iodef record tells CAs where to report refused or suspicious requests.")
			}
			if !c.DNSSEC {
				add(model.SevInfo, "caa", "CAA records not DNSSEC-validated", "The resolver did not authenticate the CAA answer (zone unsigned, or resolver not validating); a spoofed answer could hide them.")
			}
		}
	}
	if d := s.DANE; d != nil && d.Error == "" && len(chain) > 0 {
		if len(d.Records) == 0 {
			if isMailPort(s.Port) {
				add(model.SevLow, "dane", "No DANE TLSA records", "Without DANE (RFC 7672), sending mail servers cannot authenticate this MX and fall back to unauthenticated TLS. Publish "+d.Name+" TLSA 3 1 1 <SPKI SHA-256> in a DNSSEC-signed zone (or use MTA-STS).")
			}
		} else {
			dnsscan.MatchTLSA(d, chain)
			var desc []string
			for _, r := range d.Records {
				desc = append(desc, fmt.Sprintf("%d %d %d (%s)", r.Usage, r.Selector, r.MatchingType, dnsscan.UsageName(r.Usage)))
			}
			switch {
			case !d.Matched:
				add(model.SevCritical, "dane", "TLSA records do not match the served certificate", "No record at "+d.Name+" ("+strings.Join(desc, ", ")+") matches the chain: DANE-validating clients (e.g. Postfix, Exim) refuse to connect. Update the TLSA records before or together with certificate changes.")
			default:
				add(model.SevOK, "dane", "TLSA record matches the served certificate", strings.Join(desc, ", "))
				stale := 0
				for _, r := range d.Records {
					if !r.Matches {
						stale++
					}
				}
				if stale > 0 {
					add(model.SevInfo, "dane", fmt.Sprintf("%d TLSA record(s) do not match", stale), "Fine during a key rollover; remove them afterwards.")
				}
			}
			if !d.DNSSEC {
				add(model.SevHigh, "dane", "TLSA records not DNSSEC-validated", "DANE clients ignore TLSA records that are not DNSSEC-authenticated. Sign the zone (or check that the resolver validates).")
			}
			if isMailPort(s.Port) {
				for _, r := range d.Records {
					if r.Usage == 0 || r.Usage == 1 {
						add(model.SevMedium, "dane", "PKIX-TA/PKIX-EE TLSA usage on SMTP", "RFC 7672 §3.1.3: SMTP clients treat usages 0 and 1 as unusable; use DANE-EE (3) or DANE-TA (2).")
						break
					}
				}
			}
			for _, r := range d.Records {
				if r.MatchingType == 0 {
					add(model.SevInfo, "dane", "TLSA record with full data (matching type 0)", "Prefer SHA-256 (3 1 1): shorter and survives re-issuance with the same key.")
					break
				}
			}
		}
	}
	return f
}

// pkiFindings rates live revocation status and Certificate Transparency.
func pkiFindings(t *model.TLSResult, now time.Time) []model.Finding {
	var f []model.Finding
	add := func(sev model.Severity, cat, title, detail string) {
		f = append(f, model.Finding{Severity: sev, Category: cat, Title: title, Detail: detail})
	}
	if t == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	if rv := t.Revocation; rv != nil {
		if !rv.IssuerKnown {
			add(model.SevInfo, "revocation", "Revocation not checked: issuer certificate unavailable", "The server did not send the issuer and it could not be fetched (AIA).")
		}
		if o := rv.OCSP; o != nil {
			switch {
			case o.Error != "":
				add(model.SevMedium, "revocation", "OCSP responder failed", o.URL+": "+o.Error+". Most clients then soft-fail; Must-Staple and some enterprise clients hard-fail.")
			case o.Status == "revoked":
				detail := "The CA's OCSP responder reports the served certificate as revoked"
				if o.RevokedAt != nil {
					detail += " since " + o.RevokedAt.Format("2006-01-02")
				}
				if o.Reason != "" {
					detail += " (" + o.Reason + ")"
				}
				add(model.SevCritical, "revocation", "Certificate revoked (OCSP)", detail+". Replace it immediately.")
			case o.Status == "unknown":
				add(model.SevHigh, "revocation", "OCSP responder does not know the certificate", "The responder answered 'unknown' for this serial.")
			default:
				add(model.SevOK, "revocation", "OCSP status good", fmt.Sprintf("%s answered in %d ms.", o.URL, o.ResponseMs))
			}
			if o.Error == "" {
				if !o.SignatureValid {
					add(model.SevHigh, "revocation", "OCSP response signature invalid", o.SignatureError)
				}
				switch {
				case o.NextUpdate != nil && now.After(*o.NextUpdate):
					add(model.SevHigh, "revocation", "OCSP response expired", "nextUpdate "+o.NextUpdate.Format(time.RFC3339)+" has passed; clients reject it.")
				case o.NextUpdate == nil:
					add(model.SevLow, "revocation", "OCSP response without nextUpdate", "Clients cannot tell how long to cache it.")
				}
				if !o.ThisUpdate.IsZero() && now.Sub(o.ThisUpdate) > 4*24*time.Hour {
					add(model.SevLow, "revocation", "Stale OCSP response", "thisUpdate "+o.ThisUpdate.Format("2006-01-02")+": the Baseline Requirements ask for fresh responses at least every 4 days.")
				}
				if o.ResponseMs > 2000 {
					add(model.SevLow, "revocation", "Slow OCSP responder", fmt.Sprintf("%d ms; browsers time out OCSP checks after about a second.", o.ResponseMs))
				}
			}
		}
		if c := rv.CRL; c != nil {
			switch {
			case c.Error != "":
				add(model.SevMedium, "revocation", "CRL unavailable", c.URL+": "+c.Error)
			case c.Revoked:
				detail := "The certificate's serial is on the CA's CRL"
				if c.Reason != "" {
					detail += " (" + c.Reason + ")"
				}
				add(model.SevCritical, "revocation", "Certificate revoked (CRL)", detail+". Replace it immediately.")
			default:
				add(model.SevOK, "revocation", "Not on the CRL", fmt.Sprintf("%s: %d entries, %d KB.", c.URL, c.Entries, c.Size/1024))
			}
			if c.Error == "" {
				if !c.SignatureValid {
					add(model.SevHigh, "revocation", "CRL signature invalid", c.SignatureError)
				}
				if c.NextUpdate != nil && now.After(*c.NextUpdate) {
					add(model.SevHigh, "revocation", "CRL expired", "nextUpdate "+c.NextUpdate.Format(time.RFC3339)+" has passed; clients that use the CRL treat revocation status as unknown.")
				}
				if c.Size > 10<<20 {
					add(model.SevInfo, "revocation", "Large CRL", fmt.Sprintf("%d MB: slow for clients that download it.", c.Size>>20))
				}
			}
		}
		if rv.MustStaple && !rv.Stapled {
			add(model.SevHigh, "revocation", "OCSP Must-Staple certificate served without a stapled response", "The certificate demands OCSP stapling (RFC 7633); Firefox refuses the connection when no OCSP response is stapled. Enable stapling.")
		}
	}
	if c := t.CT; c != nil {
		publicly := t.ChainTrusted != nil && *t.ChainTrusted
		got := len(c.Logs)
		switch {
		case !publicly:
		case c.Embedded >= c.Required || c.TLSExtension >= 2:
			add(model.SevOK, "ct", "Certificate Transparency policy met", fmt.Sprintf("%d embedded and %d TLS-delivered SCTs from %d logs (%d required for a %d-day certificate).", c.Embedded, c.TLSExtension, got, c.Required, c.LifetimeDays))
		default:
			add(model.SevMedium, "ct", "Too few SCTs for the browsers' CT policy", fmt.Sprintf("%d embedded and %d TLS-delivered SCTs; Chrome and Safari require %d embedded SCTs for a %d-day certificate (or 2 delivered via TLS/OCSP). The certificate may be rejected.", c.Embedded, c.TLSExtension, c.Required, c.LifetimeDays))
		}
		if s := c.Search; s != nil {
			if s.Error != "" {
				add(model.SevInfo, "ct", "CT log search failed", s.Error)
			} else if s.Total > 0 {
				var parts []string
				for _, i := range s.Issuers {
					parts = append(parts, fmt.Sprintf("%s (%d)", i.Issuer, i.Count))
				}
				sev := model.SevInfo
				title := fmt.Sprintf("%d certificates for %s logged in the last %d days", s.Total, s.Domain, s.Days)
				if len(s.Issuers) > 1 {
					title = fmt.Sprintf("Certificates from %d different CAs logged for %s in the last %d days", len(s.Issuers), s.Domain, s.Days)
					sev = model.SevLow
				}
				add(sev, "ct", title, strings.Join(parts, "; ")+". Review that every issuance was expected.")
			}
		}
	}
	return f
}
