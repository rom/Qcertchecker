// Package portspec parses port specifications such as "80", "80,443,8080" and
// "8000-8100", including mixtures like "80,443,8000-8010".
package portspec

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// DefaultPorts is the port set used when the user does not specify any: HTTPS
// and SSH, the two most common certificate/crypto-bearing services.
var DefaultPorts = []int{22, 443}

// Service names well-known ports that carry TLS (directly or via STARTTLS)
// or SSH. It drives the "common" and "tls" port keywords and is shown next
// to the port in reports.
var Service = map[int]string{
	21:    "ftp (STARTTLS)",
	22:    "ssh",
	25:    "smtp (STARTTLS)",
	53:    "dns (UDP/TCP)",
	88:    "kerberos",
	110:   "pop3 (STARTTLS)",
	119:   "nntp (STARTTLS)",
	143:   "imap (STARTTLS)",
	161:   "snmp (UDP)",
	389:   "ldap (STARTTLS)",
	443:   "https",
	445:   "smb",
	465:   "smtps",
	500:   "ike (UDP)",
	563:   "nntps",
	587:   "submission (STARTTLS)",
	636:   "ldaps",
	853:   "dns-over-tls",
	989:   "ftps-data",
	990:   "ftps",
	992:   "telnets",
	993:   "imaps",
	994:   "ircs",
	995:   "pop3s",
	623:   "ipmi (UDP)",
	1194:  "openvpn",
	4460:  "nts-ke",
	5900:  "vnc",
	6379:  "redis",
	6380:  "redis (TLS)",
	27017: "mongodb",
	51820: "wireguard (UDP)",
	1443:  "https-alt",
	1433:  "mssql (TDS)",
	2083:  "radsec / cpanel-https",
	2087:  "whm-https",
	2096:  "webmail-https",
	2222:  "ssh-alt",
	2376:  "docker-tls",
	2484:  "oracle-tcps",
	3268:  "ldap-gc (STARTTLS)",
	3269:  "ldaps-gc",
	3306:  "mysql (STARTTLS)",
	3389:  "rdp (TLS)",
	4190:  "managesieve (STARTTLS)",
	4443:  "https-alt",
	4500:  "ipsec-nat-t (UDP)",
	5061:  "sips",
	5222:  "xmpp-client (STARTTLS)",
	5223:  "xmpp-client-tls",
	5269:  "xmpp-server (STARTTLS)",
	5432:  "postgres (STARTTLS)",
	5671:  "amqps",
	5986:  "winrm-https",
	6443:  "kubernetes-api",
	6514:  "syslog-tls",
	6697:  "ircs",
	8443:  "https-alt",
	8883:  "mqtts",
	9093:  "kafka-ssl",
	9443:  "https-alt",
	10250: "kubelet",
	10443: "https-alt",
}

// CommonPorts is a broad set of the most frequently deployed TLS, STARTTLS
// and SSH ports, selectable with the "common" keyword.
var CommonPorts = []int{21, 22, 25, 110, 143, 389, 443, 465, 587, 636, 853, 990, 993, 995,
	1443, 2222, 3306, 3389, 5222, 5432, 5671, 5986, 6443, 8443, 8883, 9443}

// UDP-only (or DNS) service ports that are not TLS/SSH.
var nonTLS = map[int]bool{53: true, 88: true, 161: true, 445: true, 500: true, 623: true, 1194: true, 4500: true, 5900: true, 51820: true}

// TLSPorts returns every TLS, STARTTLS and SSH port ("tls" keyword).
func TLSPorts() []int {
	out := make([]int, 0, len(Service))
	for p := range Service {
		if !nonTLS[p] {
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// AllPorts returns every named port, including DNS (53), Kerberos (88), SNMP
// (UDP 161), SMB (445), IKE (UDP 500, 4500), IPMI (UDP 623), OpenVPN (1194)
// and WireGuard (UDP 51820) ("all").
func AllPorts() []int {
	out := make([]int, 0, len(Service))
	for p := range Service {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// Name returns "443/https" style labels, or just the number.
func Name(port int) string {
	if s, ok := Service[port]; ok {
		return strconv.Itoa(port) + "/" + s
	}
	return strconv.Itoa(port)
}

// Parse turns a port spec string into a sorted, de-duplicated list of ports.
func Parse(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("empty port specification")
	}

	seen := map[int]struct{}{}
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "-") {
			lo, hi, err := parseRange(tok)
			if err != nil {
				return nil, err
			}
			for p := lo; p <= hi; p++ {
				seen[p] = struct{}{}
			}
			continue
		}
		p, err := parsePort(tok)
		if err != nil {
			return nil, err
		}
		seen[p] = struct{}{}
	}

	if len(seen) == 0 {
		return nil, fmt.Errorf("port specification %q yielded no ports", spec)
	}

	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

func parseRange(tok string) (int, int, error) {
	parts := strings.SplitN(tok, "-", 2)
	lo, err := parsePort(strings.TrimSpace(parts[0]))
	if err != nil {
		return 0, 0, err
	}
	hi, err := parsePort(strings.TrimSpace(parts[1]))
	if err != nil {
		return 0, 0, err
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("port range %q is reversed", tok)
	}
	return lo, hi, nil
}

func parsePort(tok string) (int, error) {
	p, err := strconv.Atoi(tok)
	if err != nil {
		return 0, fmt.Errorf("invalid port %q", tok)
	}
	if p < 1 || p > 65535 {
		return 0, fmt.Errorf("port %d out of range (1-65535)", p)
	}
	return p, nil
}
