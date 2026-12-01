// Package snmpscan checks an SNMP agent (UDP 161) without credentials:
// SNMPv3 engine discovery (RFC 3414 §4) reveals the authoritative engine ID
// (vendor, often a MAC address), boots and uptime; SNMPv1/v2c GetRequests
// for sysDescr test whether default or supplied community strings grant
// read access.
package snmpscan

import (
	"context"
	"crypto/rand"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// Options configure a scan.
type Options struct {
	Timeout time.Duration
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	// Communities to try with SNMPv1 and v2c (default: "public").
	Communities []string
}

// ---------------------------------------------------------------------------
// BER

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

func berInt(v int64) []byte {
	b := big.NewInt(v).Bytes()
	if len(b) == 0 || b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return tlv(0x02, b)
}

func seq(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return tlv(0x30, b)
}

func octets(s []byte) []byte { return tlv(0x04, s) }

var sysDescrOID = []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00} // 1.3.6.1.2.1.1.1.0

func reqID() int64 {
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<30))
	return n.Int64() + 1
}

// getRequest builds a v1 (version 0) or v2c (version 1) GetRequest.
func getRequest(version int64, community string, id int64) []byte {
	varbinds := seq(seq(sysDescrOID, []byte{0x05, 0x00}))
	pdu := tlv(0xa0, append(append(append(berInt(id), berInt(0)...), berInt(0)...), varbinds...))
	return seq(berInt(version), octets([]byte(community)), pdu)
}

// discovery builds an SNMPv3 noAuthNoPriv reportable GetRequest with an
// empty engine ID, which makes the agent answer with a Report carrying its
// authoritative engine ID, boots and time.
func discovery(msgID int64) []byte {
	global := seq(berInt(msgID), berInt(65507), octets([]byte{0x04}), berInt(3))
	usm := seq(octets(nil), berInt(0), berInt(0), octets(nil), octets(nil), octets(nil))
	pdu := tlv(0xa0, append(append(append(berInt(msgID), berInt(0)...), berInt(0)...), seq()...))
	scoped := seq(octets(nil), octets(nil), pdu)
	return seq(berInt(3), global, octets(usm), scoped)
}

// ---------------------------------------------------------------------------

func exchange(ctx context.Context, addr string, msg []byte, o Options) ([]byte, error) {
	wait := o.Timeout
	if wait > 3*time.Second {
		wait = 3 * time.Second
	}
	for attempt := 0; attempt < 2; attempt++ {
		var c net.Conn
		var err error
		dctx, cancel := context.WithTimeout(ctx, o.Timeout)
		if o.Dial != nil {
			c, err = o.Dial(dctx, "udp", addr)
		} else {
			var d net.Dialer
			c, err = d.DialContext(dctx, "udp", addr)
		}
		cancel()
		if err != nil {
			return nil, err
		}
		c.SetDeadline(time.Now().Add(wait))
		if _, err := c.Write(msg); err != nil {
			c.Close()
			return nil, err
		}
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		c.Close()
		if err == nil {
			return buf[:n], nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, errors.New("no response")
}

type v3Message struct {
	Version  int
	Global   asn1.RawValue
	Security []byte
	Scoped   asn1.RawValue
}

type usmParams struct {
	EngineID []byte
	Boots    int
	Time     int
	User     []byte
	Auth     []byte
	Priv     []byte
}

type v2Message struct {
	Version   int
	Community []byte
	PDU       asn1.RawValue
}

// sysDescr extracts the first varbind value of a Response PDU.
func sysDescr(pdu asn1.RawValue) (string, bool) {
	if pdu.Tag != 2 { // GetResponse [2]
		return "", false
	}
	var p struct {
		ID, Err, Idx int
		Binds        []struct {
			OID   asn1.ObjectIdentifier
			Value asn1.RawValue
		}
	}
	if _, err := asn1.UnmarshalWithParams(pdu.FullBytes, &p, "tag:2"); err != nil {
		// Some agents' encodings trip strict decoding; fall back to scanning.
		return "", true
	}
	if p.Err != 0 {
		return "", false
	}
	if len(p.Binds) > 0 && p.Binds[0].Value.Tag == 4 {
		return string(p.Binds[0].Value.Bytes), true
	}
	return "", true
}

// Scan probes the SNMP agent at host:port.
func Scan(ctx context.Context, host string, port int, o Options) (*model.SNMPResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	if len(o.Communities) == 0 {
		o.Communities = []string{"public"}
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	res := &model.SNMPResult{}
	answered := false

	if b, err := exchange(ctx, addr, discovery(reqID()), o); err == nil {
		var m v3Message
		if _, err := asn1.Unmarshal(b, &m); err == nil && m.Version == 3 {
			var u usmParams
			if _, err := asn1.Unmarshal(m.Security, &u); err == nil {
				answered, res.V3 = true, true
				res.EngineID = hex.EncodeToString(u.EngineID)
				res.EngineEnterprise, res.EngineFormat, res.EngineData = DecodeEngineID(u.EngineID)
				res.EngineBoots = u.Boots
				if u.Time > 0 {
					res.EngineUptime = (time.Duration(u.Time) * time.Second).String()
				}
			}
		}
	}
	// Community probes run concurrently: a wrong community (or a disabled
	// SNMP version) is only visible as silence, which costs a full timeout.
	type probe struct {
		version int64
		idx     int
		ok      bool
		descr   string
		replied bool
	}
	var probes []*probe
	for _, ver := range []int64{0, 1} {
		for i := range o.Communities {
			probes = append(probes, &probe{version: ver, idx: i})
		}
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, p := range probes {
		wg.Add(1)
		go func(p *probe) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			b, err := exchange(ctx, addr, getRequest(p.version, o.Communities[p.idx], reqID()), o)
			if err != nil {
				return
			}
			var m v2Message
			if _, err := asn1.Unmarshal(b, &m); err != nil || int64(m.Version) != p.version {
				return
			}
			p.replied = true
			p.descr, p.ok = sysDescr(m.PDU)
		}(p)
	}
	wg.Wait()
	for _, p := range probes {
		if !p.replied {
			continue
		}
		answered = true
		if !p.ok {
			continue
		}
		if p.version == 0 {
			res.V1Communities = append(res.V1Communities, o.Communities[p.idx])
		} else {
			res.V2cCommunities = append(res.V2cCommunities, o.Communities[p.idx])
		}
		if res.SysDescr == "" {
			res.SysDescr = p.descr
		}
	}
	if !answered {
		return nil, fmt.Errorf("no SNMP response on UDP %d", port)
	}
	return res, nil
}

// Enterprise numbers (IANA PEN) commonly found in engine IDs.
var enterprises = map[uint32]string{
	9: "Cisco", 11: "HP", 311: "Microsoft", 674: "Dell", 1588: "Brocade", 1916: "Extreme Networks",
	2011: "Huawei", 2620: "Check Point", 2636: "Juniper", 3375: "F5", 4526: "Netgear", 6527: "Nokia",
	6876: "VMware", 8072: "Net-SNMP", 11129: "Google", 12356: "Fortinet", 14988: "MikroTik", 25461: "Palo Alto Networks",
	25506: "H3C", 30065: "Arista", 41112: "Ubiquiti", 6574: "Synology", 24681: "QNAP",
}

// DecodeEngineID interprets an RFC 3411 SnmpEngineID.
func DecodeEngineID(id []byte) (enterprise, format, data string) {
	if len(id) < 5 {
		return "", "", ""
	}
	pen := binary.BigEndian.Uint32(id) & 0x7fffffff
	enterprise = enterprises[pen]
	if enterprise == "" {
		enterprise = "enterprise " + strconv.Itoa(int(pen))
	}
	if id[0]&0x80 == 0 {
		return enterprise, "pre-RFC 3411", hex.EncodeToString(id[4:])
	}
	rest := id[5:]
	switch id[4] {
	case 1:
		format = "IPv4"
		if len(rest) == 4 {
			data = net.IP(rest).String()
		}
	case 2:
		format = "IPv6"
		if len(rest) == 16 {
			data = net.IP(rest).String()
		}
	case 3:
		format = "MAC"
		if len(rest) == 6 {
			data = net.HardwareAddr(rest).String()
		}
	case 4:
		format, data = "text", string(rest)
	case 5:
		format, data = "octets", hex.EncodeToString(rest)
	default:
		format, data = "enterprise-specific", hex.EncodeToString(rest)
	}
	data = strings.TrimSpace(data)
	return
}
