// Package ldapscan reads an LDAP server's root DSE anonymously (RFC 4512
// §5.1: supported versions, SASL mechanisms, extensions such as StartTLS,
// naming contexts, and Active Directory functional levels) and checks how
// it answers an anonymous simple bind (RFC 4513 §5.1.1: empty name and
// password). No credentials are sent and nothing below the root DSE is
// read. TLS itself is analysed by the regular TLS scanner (STARTTLS on
// 389/3268, LDAPS on 636/3269).
package ldapscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// Options configure a scan.
type Options struct {
	Timeout time.Duration
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	TLS     bool // LDAPS
	SNI     string
}

// ---------------------------------------------------------------------------
// minimal BER

func tlv(tag byte, body []byte) []byte {
	l := len(body)
	var lb []byte
	switch {
	case l < 0x80:
		lb = []byte{byte(l)}
	case l < 0x100:
		lb = []byte{0x81, byte(l)}
	default:
		lb = []byte{0x82, byte(l >> 8), byte(l)}
	}
	return append(append([]byte{tag}, lb...), body...)
}

func cat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func berInt(tag byte, v int) []byte { return tlv(tag, []byte{byte(v)}) } // 0..127

func str(s string) []byte { return tlv(0x04, []byte(s)) }

type elem struct {
	tag  byte
	body []byte
}

// next splits one TLV off b.
func next(b []byte) (elem, []byte, error) {
	if len(b) < 2 {
		return elem{}, nil, errors.New("truncated BER")
	}
	tag, l, p := b[0], int(b[1]), 2
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 3 || len(b) < 2+n {
			return elem{}, nil, errors.New("bad BER length")
		}
		l = 0
		for _, x := range b[2 : 2+n] {
			l = l<<8 | int(x)
		}
		p += n
	}
	if len(b) < p+l {
		return elem{}, nil, errors.New("truncated BER")
	}
	return elem{tag, b[p : p+l]}, b[p+l:], nil
}

func children(b []byte) ([]elem, error) {
	var out []elem
	for len(b) > 0 {
		e, rest, err := next(b)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
		b = rest
	}
	return out, nil
}

// readMessage reads one LDAPMessage and returns its protocolOp element.
func readMessage(r *bufio.Reader) (elem, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return elem{}, err
	}
	if hdr[0] != 0x30 {
		return elem{}, errors.New("not an LDAP message")
	}
	l := int(hdr[1])
	raw := append([]byte(nil), hdr...)
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 3 {
			return elem{}, errors.New("bad LDAP length")
		}
		lb := make([]byte, n)
		if _, err := io.ReadFull(r, lb); err != nil {
			return elem{}, err
		}
		raw = append(raw, lb...)
		l = 0
		for _, x := range lb {
			l = l<<8 | int(x)
		}
	}
	if l > 1<<20 {
		return elem{}, errors.New("LDAP message too large")
	}
	body := make([]byte, l)
	if _, err := io.ReadFull(r, body); err != nil {
		return elem{}, err
	}
	kids, err := children(body)
	if err != nil || len(kids) < 2 {
		return elem{}, errors.New("malformed LDAP message")
	}
	return kids[1], nil
}

// ---------------------------------------------------------------------------

var rootAttrs = []string{"namingContexts", "supportedLDAPVersion", "supportedSASLMechanisms", "supportedExtension",
	"supportedCapabilities", "vendorName", "vendorVersion", "domainFunctionality", "forestFunctionality",
	"domainControllerFunctionality", "dnsHostName"}

// rootDSERequest is a base-scope search of "" for (objectClass=*).
func rootDSERequest(id int) []byte {
	var attrs []byte
	for _, a := range rootAttrs {
		attrs = append(attrs, str(a)...)
	}
	search := tlv(0x63, cat(str(""), tlv(0x0a, []byte{0}), tlv(0x0a, []byte{0}), berInt(0x02, 0), berInt(0x02, 10),
		tlv(0x01, []byte{0}), tlv(0x87, []byte("objectClass")), tlv(0x30, attrs)))
	return tlv(0x30, cat(berInt(0x02, id), search))
}

// anonymousBind is a simple bind with an empty name and password.
func anonymousBind(id int) []byte {
	bind := tlv(0x60, cat(berInt(0x02, 3), str(""), tlv(0x80, nil)))
	return tlv(0x30, cat(berInt(0x02, id), bind))
}

// ResultName names an LDAP resultCode (RFC 4511 §4.1.9).
func ResultName(c int) string {
	names := map[int]string{0: "success", 1: "operationsError", 2: "protocolError", 7: "authMethodNotSupported",
		8: "strongerAuthRequired", 13: "confidentialityRequired", 48: "inappropriateAuthentication",
		49: "invalidCredentials", 50: "insufficientAccessRights", 53: "unwillingToPerform"}
	if n, ok := names[c]; ok {
		return n + " (" + strconv.Itoa(c) + ")"
	}
	return "resultCode " + strconv.Itoa(c)
}

func resultCode(op elem) int {
	kids, err := children(op.body)
	if err != nil || len(kids) == 0 || kids[0].tag != 0x0a || len(kids[0].body) == 0 {
		return -1
	}
	return int(kids[0].body[0])
}

// AD functional levels (msDS-Behavior-Version).
var adLevels = map[string]string{"0": "Windows 2000", "1": "Windows Server 2003 interim", "2": "Windows Server 2003",
	"3": "Windows Server 2008", "4": "Windows Server 2008 R2", "5": "Windows Server 2012", "6": "Windows Server 2012 R2",
	"7": "Windows Server 2016", "10": "Windows Server 2025"}

// ADLevelNumber returns the numeric level of a name from adLevels (-1 if unknown).
func ADLevelNumber(name string) int {
	for k, v := range adLevels {
		if v == name {
			n, _ := strconv.Atoi(k)
			return n
		}
	}
	return -1
}

const (
	oidStartTLS = "1.3.6.1.4.1.1466.20037"
	oidADCap    = "1.2.840.113556.1.4.800"
)

// Scan queries the root DSE and tries an anonymous bind.
func Scan(ctx context.Context, host string, port int, o Options) (*model.LDAPResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	var c net.Conn
	var err error
	if o.Dial != nil {
		c, err = o.Dial(dctx, "tcp", addr)
	} else {
		var d net.Dialer
		c, err = d.DialContext(dctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(o.Timeout))
	if o.TLS {
		tc := tls.Client(c, &tls.Config{ServerName: o.SNI, InsecureSkipVerify: true}) // the chain is verified by the TLS scan
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		c = tc
	}
	br := bufio.NewReader(c)
	res := &model.LDAPResult{OverTLS: o.TLS}
	if _, err := c.Write(rootDSERequest(1)); err != nil {
		return nil, err
	}
	attrs := map[string][]string{}
	for {
		op, err := readMessage(br)
		if err != nil {
			if res.RootDSE {
				break
			}
			return nil, fmt.Errorf("no LDAP response: %w", err)
		}
		if op.tag == 0x64 { // SearchResultEntry
			kids, err := children(op.body)
			if err != nil || len(kids) < 2 {
				continue
			}
			res.RootDSE = true
			list, _ := children(kids[1].body)
			for _, a := range list {
				pair, err := children(a.body)
				if err != nil || len(pair) < 2 {
					continue
				}
				vals, _ := children(pair[1].body)
				for _, v := range vals {
					attrs[string(pair[0].body)] = append(attrs[string(pair[0].body)], string(v.body))
				}
			}
			continue
		}
		if op.tag == 0x65 { // SearchResultDone
			if rc := resultCode(op); rc != 0 && !res.RootDSE {
				res.Error = "root DSE search: " + ResultName(rc)
			}
			break
		}
	}
	get := func(name string) []string {
		for k, v := range attrs {
			if equalFold(k, name) {
				return v
			}
		}
		return nil
	}
	for _, v := range get("supportedLDAPVersion") {
		res.Versions = append(res.Versions, "LDAPv"+v)
	}
	sort.Strings(res.Versions)
	res.SASLMechanisms = get("supportedSASLMechanisms")
	res.NamingContexts = get("namingContexts")
	for _, e := range get("supportedExtension") {
		if e == oidStartTLS {
			res.StartTLS = true
		}
	}
	for _, cp := range get("supportedCapabilities") {
		if cp == oidADCap {
			res.ActiveDirectory = true
		}
	}
	if v := get("vendorName"); len(v) > 0 {
		res.Vendor = v[0]
		if vv := get("vendorVersion"); len(vv) > 0 {
			res.Vendor += " " + vv[0]
		}
	}
	level := func(name string) string {
		if v := get(name); len(v) > 0 {
			if l, ok := adLevels[v[0]]; ok {
				return l
			}
			return "level " + v[0]
		}
		return ""
	}
	res.DomainLevel, res.ForestLevel, res.DCLevel = level("domainFunctionality"), level("forestFunctionality"), level("domainControllerFunctionality")
	if v := get("dnsHostName"); len(v) > 0 {
		res.DNSHostName = v[0]
	}
	if res.ActiveDirectory && res.Vendor == "" {
		res.Vendor = "Microsoft Active Directory"
	}

	// Anonymous simple bind.
	if _, err := c.Write(anonymousBind(2)); err == nil {
		if op, err := readMessage(br); err == nil && op.tag == 0x61 {
			if rc := resultCode(op); rc == 0 {
				res.AnonymousBind = "accepted"
			} else {
				res.AnonymousBind = ResultName(rc)
			}
		}
	}
	// Polite unbind.
	c.Write(tlv(0x30, cat(berInt(0x02, 3), tlv(0x42, nil))))
	return res, nil
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i]|0x20, b[i]|0x20
		if x != y {
			return false
		}
	}
	return true
}
