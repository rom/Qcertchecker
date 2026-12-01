package ldapscan

import (
	"bufio"
	"context"
	"net"
	"testing"
	"time"
)

func attr(name string, vals ...string) []byte {
	var v []byte
	for _, x := range vals {
		v = append(v, str(x)...)
	}
	return tlv(0x30, cat(str(name), tlv(0x31, v)))
}

// fakeLDAP answers the root DSE search and the anonymous bind.
func fakeLDAP(t *testing.T, entry []byte, bindRC byte) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				br := bufio.NewReader(c)
				for {
					op, err := readMessage(br)
					if err != nil {
						return
					}
					switch op.tag {
					case 0x63:
						kids, _ := children(op.body)
						if len(kids) < 1 || len(kids[0].body) != 0 {
							return
						}
						c.Write(tlv(0x30, cat(berInt(0x02, 1), tlv(0x64, cat(str(""), tlv(0x30, entry))))))
						c.Write(tlv(0x30, cat(berInt(0x02, 1), tlv(0x65, cat(tlv(0x0a, []byte{0}), str(""), str(""))))))
					case 0x60:
						c.Write(tlv(0x30, cat(berInt(0x02, 2), tlv(0x61, cat(tlv(0x0a, []byte{bindRC}), str(""), str(""))))))
					case 0x42:
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestActiveDirectory(t *testing.T) {
	entry := cat(attr("namingContexts", "DC=corp,DC=example", "CN=Configuration,DC=corp,DC=example"),
		attr("supportedLDAPVersion", "3", "2"),
		attr("supportedSASLMechanisms", "GSSAPI", "GSS-SPNEGO", "EXTERNAL", "DIGEST-MD5"),
		attr("supportedExtension", "1.3.6.1.4.1.1466.20037", "1.3.6.1.4.1.4203.1.11.3"),
		attr("supportedCapabilities", "1.2.840.113556.1.4.800", "1.2.840.113556.1.4.1791"),
		attr("domainFunctionality", "4"), attr("forestFunctionality", "4"), attr("domainControllerFunctionality", "7"),
		attr("dnsHostName", "dc1.corp.example"))
	r, err := Scan(context.Background(), "127.0.0.1", fakeLDAP(t, entry, 0), Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !r.RootDSE || !r.ActiveDirectory || !r.StartTLS || r.DomainLevel != "Windows Server 2008 R2" || r.DCLevel != "Windows Server 2016" ||
		len(r.Versions) != 2 || r.Versions[0] != "LDAPv2" || r.AnonymousBind != "accepted" || r.DNSHostName != "dc1.corp.example" ||
		r.Vendor != "Microsoft Active Directory" || len(r.SASLMechanisms) != 4 {
		t.Fatalf("%+v", r)
	}
	if ADLevelNumber(r.DomainLevel) != 4 {
		t.Error("level number")
	}
}

func TestOpenLDAPStrongAuth(t *testing.T) {
	entry := cat(attr("supportedLDAPVersion", "3"), attr("supportedSASLMechanisms", "SCRAM-SHA-256", "PLAIN"),
		attr("vendorName", "OpenLDAP"), attr("namingContexts", "dc=example,dc=org"))
	r, err := Scan(context.Background(), "127.0.0.1", fakeLDAP(t, entry, 8), Options{Timeout: 2 * time.Second})
	if err != nil || r.StartTLS || r.AnonymousBind != "strongerAuthRequired (8)" || r.Vendor != "OpenLDAP" {
		t.Fatalf("%+v %v", r, err)
	}
}
