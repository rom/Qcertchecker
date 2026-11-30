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
var StartTLSProtocols = []string{"smtp", "imap", "pop3", "ftp", "xmpp", "ldap", "postgres"}

// DefaultStartTLS maps well-known plaintext ports to their STARTTLS dialect.
var DefaultStartTLS = map[int]string{
	21:   "ftp",
	25:   "smtp",
	110:  "pop3",
	143:  "imap",
	389:  "ldap",
	587:  "smtp",
	5222: "xmpp",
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
	case "xmpp":
		fmt.Fprintf(c, "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='%s' version='1.0'>", xmlEscape(host))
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
