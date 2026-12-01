package dnsscan

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Minimal DNS wire format (RFC 1035, EDNS0 RFC 6891, DNSSEC RFC 4034).

// RR types.
const (
	TypeA          = 1
	TypeNS         = 2
	TypeSOA        = 6
	TypeTXT        = 16
	TypeAAAA       = 28
	TypeOPT        = 41
	TypeDS         = 43
	TypeRRSIG      = 46
	TypeNSEC       = 47
	TypeDNSKEY     = 48
	TypeNSEC3      = 50
	TypeNSEC3PARAM = 51
	TypeTLSA       = 52
	TypeCNAME      = 5
	TypeCAA        = 257
	ClassIN        = 1
	ClassCH        = 3
)

var typeNames = map[uint16]string{TypeA: "A", TypeNS: "NS", TypeSOA: "SOA", TypeTXT: "TXT", TypeAAAA: "AAAA",
	TypeDS: "DS", TypeRRSIG: "RRSIG", TypeNSEC: "NSEC", TypeDNSKEY: "DNSKEY", TypeNSEC3: "NSEC3", TypeNSEC3PARAM: "NSEC3PARAM", TypeTLSA: "TLSA", TypeCNAME: "CNAME", TypeCAA: "CAA"}

// TypeName returns the mnemonic of an RR type.
func TypeName(t uint16) string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return fmt.Sprintf("TYPE%d", t)
}

// RR is one resource record. Data is the raw RDATA; msg/off allow
// decompressing names inside it.
type RR struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	Data  []byte
	msg   []byte
	off   int
}

// Msg is a parsed DNS response.
type Msg struct {
	ID                     uint16
	AA, TC, RD, RA, AD, CD bool
	Rcode                  int
	Answer, Ns, Extra      []RR
	EDNS                   bool
}

// Query describes a question.
type Query struct {
	Name            string
	Type, Class     uint16
	RD, DO, CD      bool
	TCP             bool
	Server          string // host:port
	Timeout         time.Duration
	Dial            func(ctx context.Context, network, addr string) (net.Conn, error)
	DisableTCPRetry bool
}

func encodeName(b *bytes.Buffer, name string) error {
	name = strings.TrimSuffix(name, ".")
	if name != "" {
		for _, l := range strings.Split(name, ".") {
			if len(l) == 0 || len(l) > 63 {
				return fmt.Errorf("bad DNS label in %q", name)
			}
			b.WriteByte(byte(len(l)))
			b.WriteString(l)
		}
	}
	b.WriteByte(0)
	return nil
}

// CanonicalName returns the lower-case uncompressed wire form of a name.
func CanonicalName(name string) []byte {
	var b bytes.Buffer
	encodeName(&b, strings.ToLower(name))
	return b.Bytes()
}

func buildQuery(q Query) ([]byte, uint16, error) {
	var idb [2]byte
	rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, id)
	flags := uint16(0)
	if q.RD {
		flags |= 1 << 8
	}
	if q.CD {
		flags |= 1 << 4
	}
	binary.Write(&b, binary.BigEndian, flags)
	b.Write([]byte{0, 1, 0, 0, 0, 0, 0, 1})
	if err := encodeName(&b, q.Name); err != nil {
		return nil, 0, err
	}
	binary.Write(&b, binary.BigEndian, q.Type)
	binary.Write(&b, binary.BigEndian, q.Class)
	// OPT: root name, type 41, UDP size 1232, ext-rcode/version 0, DO flag.
	do := uint16(0)
	if q.DO {
		do = 0x8000
	}
	b.Write([]byte{0, 0, 41, 0x04, 0xd0, 0, 0})
	binary.Write(&b, binary.BigEndian, do)
	b.Write([]byte{0, 0})
	return b.Bytes(), id, nil
}

// readName decodes a possibly compressed name at off.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	end := -1
	for jumps := 0; jumps < 64; {
		if off >= len(msg) {
			return "", 0, errors.New("name overflows message")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			name := strings.Join(labels, ".")
			if name == "" {
				name = "."
			}
			return name, end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) {
				return "", 0, errors.New("bad pointer")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3fff)
			jumps++
		default:
			if off+1+l > len(msg) {
				return "", 0, errors.New("label overflows message")
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
	return "", 0, errors.New("too many compression pointers")
}

func parseMsg(b []byte) (*Msg, error) {
	if len(b) < 12 {
		return nil, errors.New("short DNS message")
	}
	m := &Msg{ID: binary.BigEndian.Uint16(b)}
	f := binary.BigEndian.Uint16(b[2:])
	m.AA, m.TC, m.RD, m.RA = f&(1<<10) != 0, f&(1<<9) != 0, f&(1<<8) != 0, f&(1<<7) != 0
	m.AD, m.CD = f&(1<<5) != 0, f&(1<<4) != 0
	m.Rcode = int(f & 0xf)
	qd, an, ns, ar := int(binary.BigEndian.Uint16(b[4:])), int(binary.BigEndian.Uint16(b[6:])), int(binary.BigEndian.Uint16(b[8:])), int(binary.BigEndian.Uint16(b[10:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := readName(b, off)
		if err != nil {
			return nil, err
		}
		off = n + 4
	}
	read := func(count int) ([]RR, error) {
		var out []RR
		for i := 0; i < count; i++ {
			name, n, err := readName(b, off)
			if err != nil {
				return nil, err
			}
			if n+10 > len(b) {
				return nil, errors.New("truncated RR")
			}
			rr := RR{Name: name, Type: binary.BigEndian.Uint16(b[n:]), Class: binary.BigEndian.Uint16(b[n+2:]), TTL: binary.BigEndian.Uint32(b[n+4:])}
			l := int(binary.BigEndian.Uint16(b[n+8:]))
			if n+10+l > len(b) {
				return nil, errors.New("truncated RDATA")
			}
			rr.Data, rr.msg, rr.off = b[n+10:n+10+l], b, n+10
			off = n + 10 + l
			out = append(out, rr)
		}
		return out, nil
	}
	var err error
	if m.Answer, err = read(an); err != nil {
		return nil, err
	}
	if m.Ns, err = read(ns); err != nil {
		return nil, err
	}
	if m.Extra, err = read(ar); err != nil {
		return nil, err
	}
	for _, rr := range m.Extra {
		if rr.Type == TypeOPT {
			m.EDNS = true
			// Extended RCODE in the TTL's high byte.
			m.Rcode |= int(rr.TTL>>24) << 4
		}
	}
	return m, nil
}

// Exchange sends a query over UDP (retrying over TCP when truncated) or TCP.
func Exchange(ctx context.Context, q Query) (*Msg, error) {
	if q.Class == 0 {
		q.Class = ClassIN
	}
	if q.Timeout <= 0 {
		q.Timeout = 5 * time.Second
	}
	pkt, id, err := buildQuery(q)
	if err != nil {
		return nil, err
	}
	network := "udp"
	if q.TCP {
		network = "tcp"
	}
	dctx, cancel := context.WithTimeout(ctx, q.Timeout)
	defer cancel()
	var c net.Conn
	if q.Dial != nil {
		c, err = q.Dial(dctx, network, q.Server)
	} else {
		var d net.Dialer
		c, err = d.DialContext(dctx, network, q.Server)
	}
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(q.Timeout))
	var resp []byte
	if q.TCP {
		out := append([]byte{byte(len(pkt) >> 8), byte(len(pkt))}, pkt...)
		if _, err := c.Write(out); err != nil {
			return nil, err
		}
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return nil, err
		}
		resp = make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(c, resp); err != nil {
			return nil, err
		}
	} else {
		if _, err := c.Write(pkt); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return nil, err
			}
			if n >= 2 && binary.BigEndian.Uint16(buf) == id {
				resp = buf[:n]
				break
			}
		}
	}
	m, err := parseMsg(resp)
	if err != nil {
		return nil, err
	}
	if m.ID != id {
		return nil, errors.New("DNS response ID mismatch")
	}
	if m.TC && !q.TCP && !q.DisableTCPRetry {
		q.TCP = true
		return Exchange(ctx, q)
	}
	return m, nil
}

// canonicalRDATA expands and lower-cases embedded names for the RR types
// whose RDATA contains domain names (RFC 4034 §6.2), as needed to verify
// signatures over NS and SOA RRsets.
func (rr RR) canonicalRDATA() []byte {
	switch rr.Type {
	case TypeNS:
		n, _, err := readName(rr.msg, rr.off)
		if err == nil {
			return CanonicalName(n)
		}
	case TypeSOA:
		mname, o, err1 := readName(rr.msg, rr.off)
		rname, o2, err2 := readName(rr.msg, o)
		if err1 == nil && err2 == nil && o2+20 <= len(rr.msg) {
			out := append(CanonicalName(mname), CanonicalName(rname)...)
			return append(out, rr.msg[o2:o2+20]...)
		}
	}
	return rr.Data
}

// nameAt decodes a name inside RDATA at relative offset rel.
func (rr RR) nameAt(rel int) (string, int, error) {
	n, end, err := readName(rr.msg, rr.off+rel)
	return n, end - rr.off, err
}

// SOASerial extracts the serial from SOA RDATA.
func (rr RR) SOASerial() (uint32, bool) {
	_, o, err := rr.nameAt(0)
	if err != nil {
		return 0, false
	}
	_, o2, err := rr.nameAt(o)
	if err != nil || o2+4 > len(rr.Data) {
		return 0, false
	}
	return binary.BigEndian.Uint32(rr.Data[o2:]), true
}

// TXT returns the concatenated character strings of a TXT RR.
func (rr RR) TXT() string {
	var sb strings.Builder
	d := rr.Data
	for len(d) > 0 {
		l := int(d[0])
		if 1+l > len(d) {
			break
		}
		sb.Write(d[1 : 1+l])
		d = d[1+l:]
	}
	return sb.String()
}

// NSName returns the target of an NS RR.
func (rr RR) NSName() string {
	n, _, err := rr.nameAt(0)
	if err != nil {
		return ""
	}
	return n
}
