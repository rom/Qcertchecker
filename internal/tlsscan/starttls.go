package tlsscan

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// StartTLS protocols understood by the prober.
var StartTLSProtocols = []string{"smtp", "imap", "pop3", "ftp", "xmpp", "xmpp-server", "ldap", "postgres", "mysql", "nntp", "sieve", "rdp"}

// DefaultStartTLS maps well-known plaintext ports to their STARTTLS dialect.
var DefaultStartTLS = map[int]string{
	21:   "ftp",
	25:   "smtp",
	110:  "pop3",
	119:  "nntp",
	143:  "imap",
	389:  "ldap",
	3268: "ldap",
	587:  "smtp",
	2525: "smtp",
	3306: "mysql",
	3389: "rdp",
	4190: "sieve",
	5222: "xmpp",
	5269: "xmpp-server",
	5432: "postgres",
}

// ValidStartTLS reports whether p names a supported STARTTLS dialect.
func ValidStartTLS(p string) bool {
	for _, s := range StartTLSProtocols {
		if s == p {
			return true
		}
	}
	return false
}

// startTLS performs the plaintext upgrade dialogue for proto on c. On return
// the connection is ready for a TLS ClientHello.
func startTLS(c net.Conn, proto, host string, deadline time.Time) error {
	c.SetDeadline(deadline)
	defer c.SetDeadline(time.Time{})
	br := bufio.NewReader(c)
	// Any bytes the server sends after accepting STARTTLS must not be left
	// buffered; protocols here all wait for our ClientHello.
	switch proto {
	case "smtp":
		if _, err := readSMTP(br); err != nil {
			return err
		}
		fmt.Fprintf(c, "EHLO qcertchecker.invalid\r\n")
		lines, err := readSMTP(br)
		if err != nil {
			return err
		}
		if !strings.Contains(strings.ToUpper(strings.Join(lines, "\n")), "STARTTLS") {
			return fmt.Errorf("SMTP server does not advertise STARTTLS")
		}
		fmt.Fprintf(c, "STARTTLS\r\n")
		lines, err = readSMTP(br)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(lines[len(lines)-1], "220") {
			return fmt.Errorf("SMTP STARTTLS refused: %s", lines[len(lines)-1])
		}
	case "imap":
		if _, err := br.ReadString('\n'); err != nil {
			return err
		}
		fmt.Fprintf(c, "a1 STARTTLS\r\n")
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				return err
			}
			if strings.HasPrefix(l, "a1 ") {
				if !strings.HasPrefix(strings.ToUpper(l), "A1 OK") {
					return fmt.Errorf("IMAP STARTTLS refused: %s", strings.TrimSpace(l))
				}
				break
			}
		}
	case "pop3":
		if _, err := br.ReadString('\n'); err != nil {
			return err
		}
		fmt.Fprintf(c, "STLS\r\n")
		l, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasPrefix(l, "+OK") {
			return fmt.Errorf("POP3 STLS refused: %s", strings.TrimSpace(l))
		}
	case "ftp":
		if _, err := readSMTP(br); err != nil { // same multi-line reply format
			return err
		}
		fmt.Fprintf(c, "AUTH TLS\r\n")
		lines, err := readSMTP(br)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(lines[len(lines)-1], "234") {
			return fmt.Errorf("FTP AUTH TLS refused: %s", lines[len(lines)-1])
		}
	case "xmpp", "xmpp-server":
		ns := "jabber:client"
		if proto == "xmpp-server" {
			ns = "jabber:server"
		}
		fmt.Fprintf(c, "<?xml version='1.0'?><stream:stream xmlns='%s' xmlns:stream='http://etherx.jabber.org/streams' to='%s' version='1.0'>", ns, xmlEscape(host))
		if err := readUntil(br, "</stream:features>"); err != nil {
			return err
		}
		fmt.Fprintf(c, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
		if err := readUntil(br, "<proceed"); err != nil {
			return err
		}
		readUntil(br, ">")
	case "ldap":
		// ExtendedRequest StartTLS (1.3.6.1.4.1.1466.20037), messageID 1.
		req := []byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16}
		req = append(req, "1.3.6.1.4.1.1466.20037"...)
		if _, err := c.Write(req); err != nil {
			return err
		}
		buf := make([]byte, 2)
		if _, err := io.ReadFull(br, buf); err != nil {
			return err
		}
		l := int(buf[1])
		if l&0x80 != 0 {
			nb := l & 0x7f
			lb := make([]byte, nb)
			if _, err := io.ReadFull(br, lb); err != nil {
				return err
			}
			l = 0
			for _, x := range lb {
				l = l<<8 | int(x)
			}
		}
		body := make([]byte, l)
		if _, err := io.ReadFull(br, body); err != nil {
			return err
		}
		// resultCode is the first ENUMERATED inside the ExtendedResponse.
		for i := 0; i+2 < len(body); i++ {
			if body[i] == 0x0a && body[i+1] == 1 {
				if body[i+2] != 0 {
					return fmt.Errorf("LDAP StartTLS refused (resultCode %d)", body[i+2])
				}
				break
			}
		}
	case "postgres":
		if _, err := c.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
			return err
		}
		b, err := br.ReadByte()
		if err != nil {
			return err
		}
		if b != 'S' {
			return fmt.Errorf("PostgreSQL server refused SSL (%q)", b)
		}
	case "nntp":
		if _, err := br.ReadString('\n'); err != nil {
			return err
		}
		fmt.Fprintf(c, "STARTTLS\r\n")
		l, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasPrefix(l, "382") {
			return fmt.Errorf("NNTP STARTTLS refused: %s", strings.TrimSpace(l))
		}
	case "sieve":
		// ManageSieve greeting: capability lines ending with OK.
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				return err
			}
			if strings.HasPrefix(strings.ToUpper(l), "OK") {
				break
			}
		}
		fmt.Fprintf(c, "STARTTLS\r\n")
		l, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasPrefix(strings.ToUpper(l), "OK") {
			return fmt.Errorf("ManageSieve STARTTLS refused: %s", strings.TrimSpace(l))
		}
	case "rdp":
		// X.224 Connection Request carrying RDP_NEG_REQ asking for TLS or
		// CredSSP (both start with a TLS handshake).
		req := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00}
		if _, err := c.Write(req); err != nil {
			return err
		}
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(br, hdr); err != nil {
			return err
		}
		n := int(hdr[2])<<8 | int(hdr[3])
		if n < 11 || n > 512 {
			return fmt.Errorf("RDP: unexpected X.224 response length %d", n)
		}
		body := make([]byte, n-4)
		if _, err := io.ReadFull(br, body); err != nil {
			return err
		}
		// body: LI, CC, dst(2), src(2), class, then RDP_NEG_RSP/FAILURE.
		if len(body) >= 15 {
			neg := body[7:]
			switch neg[0] {
			case 0x02: // RDP_NEG_RSP
				if neg[4] == 0 {
					return fmt.Errorf("RDP server selected standard RDP security (no TLS)")
				}
			case 0x03:
				return fmt.Errorf("RDP negotiation failure (code %d)", neg[4])
			}
		} else {
			return fmt.Errorf("RDP server does not support TLS (legacy RDP security only)")
		}
	case "mysql":
		// Initial handshake packet: 3-byte length, sequence id, payload.
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(br, hdr); err != nil {
			return err
		}
		n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		if n > 1<<16 {
			return fmt.Errorf("MySQL: implausible handshake length %d", n)
		}
		pl := make([]byte, n)
		if _, err := io.ReadFull(br, pl); err != nil {
			return err
		}
		if len(pl) < 1 || pl[0] == 0xff {
			return fmt.Errorf("MySQL server returned an error packet")
		}
		// Skip protocol version, NUL-terminated server version, thread id
		// (4), auth data (8), filler (1); then capability flags (2).
		i := 1
		for i < len(pl) && pl[i] != 0 {
			i++
		}
		i += 1 + 4 + 8 + 1
		if i+2 > len(pl) {
			return fmt.Errorf("MySQL: truncated handshake")
		}
		caps := int(pl[i]) | int(pl[i+1])<<8
		if caps&0x0800 == 0 {
			return fmt.Errorf("MySQL server does not support TLS")
		}
		// SSLRequest: CLIENT_SSL|PROTOCOL_41|SECURE_CONNECTION|LONG_PASSWORD.
		req := []byte{32, 0, 0, 1, 0x01, 0xaa, 0x00, 0x00, 0, 0, 0, 1, 33}
		req = append(req, make([]byte, 23)...)
		if _, err := c.Write(req); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported STARTTLS protocol %q", proto)
	}
	if br.Buffered() > 0 {
		return fmt.Errorf("%s: unexpected data after STARTTLS", proto)
	}
	return nil
}

func readSMTP(br *bufio.Reader) ([]string, error) {
	var lines []string
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return lines, err
		}
		l = strings.TrimRight(l, "\r\n")
		lines = append(lines, l)
		if len(l) < 4 || l[3] != '-' {
			if len(l) >= 1 && (l[0] == '4' || l[0] == '5') {
				return lines, fmt.Errorf("server error: %s", l)
			}
			return lines, nil
		}
	}
}

func readUntil(br *bufio.Reader, marker string) error {
	var acc strings.Builder
	for acc.Len() < 1<<16 {
		b, err := br.ReadByte()
		if err != nil {
			return err
		}
		acc.WriteByte(b)
		if strings.HasSuffix(acc.String(), marker) {
			return nil
		}
	}
	return fmt.Errorf("marker %q not found", marker)
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "'", "&apos;", `"`, "&quot;")
	return r.Replace(s)
}
