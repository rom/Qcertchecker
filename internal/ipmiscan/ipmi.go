// Package ipmiscan identifies an IPMI baseboard management controller on
// UDP 623 with the standard, unauthenticated "Get Channel Authentication
// Capabilities" request (IPMI v2.0 §22.13) — the same discovery query
// management tools and nmap's ipmi-version use. It reports the IPMI
// versions and authentication types the BMC advertises and whether
// anonymous or null-user logins are enabled. It never opens a session,
// sends credentials, or performs RAKP.
package ipmiscan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// Options configure a scan.
type Options struct {
	Timeout time.Duration
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

func checksum(b []byte) byte {
	var s byte
	for _, x := range b {
		s += x
	}
	return -s
}

// Request builds an RMCP / IPMI 1.5 session-less Get Channel
// Authentication Capabilities request for the current channel at
// Administrator privilege, asking for IPMI v2.0 extended data.
func Request() []byte {
	hdr := []byte{0x20, 0x06 << 2} // rsAddr BMC, netFn App (request), LUN 0
	body := []byte{0x81, 0x00, 0x38, 0x8e, 0x04}
	msg := append(append(hdr, checksum(hdr)), body...)
	msg = append(msg, checksum(body))
	b := []byte{0x06, 0x00, 0xff, 0x07}   // RMCP v1.0, no ACK, class IPMI
	b = append(b, 0x00)                   // auth type none
	b = append(b, 0, 0, 0, 0, 0, 0, 0, 0) // session sequence, session ID
	b = append(b, byte(len(msg)))
	return append(b, msg...)
}

var vendors = map[int]string{2: "IBM", 11: "HPE (iLO)", 343: "Intel", 674: "Dell (iDRAC)", 3704: "AMI", 7244: "Quanta",
	10876: "Supermicro", 19046: "Lenovo", 20301: "IBM/Lenovo", 28458: "Inspur", 2011: "Huawei", 5771: "Cisco", 47196: "Fujitsu", 15370: "Gigabyte", 51158: "ASRockRack"}

// Parse decodes a Get Channel Authentication Capabilities response.
func Parse(b []byte) (*model.IPMIResult, error) {
	if len(b) < 4 || b[0] != 0x06 || b[3]&0x1f != 0x07 {
		return nil, errors.New("not an RMCP/IPMI response")
	}
	if len(b) < 14 {
		return nil, errors.New("short IPMI response")
	}
	p := 4
	if b[p] == 0x06 { // RMCP+ (IPMI 2.0) session header: unexpected for this request
		return nil, errors.New("unexpected RMCP+ response")
	}
	p += 1 + 4 + 4 // auth type, sequence, session ID
	if b[4] != 0 {
		p += 16 // auth code
	}
	if p >= len(b) {
		return nil, errors.New("short IPMI response")
	}
	n := int(b[p])
	msg := b[p+1:]
	if len(msg) < n || n < 7 {
		return nil, errors.New("short IPMI message")
	}
	msg = msg[:n]
	if msg[5] != 0x38 {
		return nil, fmt.Errorf("unexpected IPMI command 0x%02x", msg[5])
	}
	data := msg[6 : len(msg)-1] // completion code ... (last byte is the checksum)
	if len(data) < 1 || data[0] != 0 {
		cc := byte(0xff)
		if len(data) > 0 {
			cc = data[0]
		}
		return nil, fmt.Errorf("BMC returned completion code 0x%02x", cc)
	}
	if len(data) < 5 {
		return nil, errors.New("short capabilities data")
	}
	r := &model.IPMIResult{Channel: int(data[1] & 0x0f)}
	auth, flags := data[2], data[3]
	add := func(bit byte, name string) {
		if auth&bit != 0 {
			r.AuthTypes = append(r.AuthTypes, name)
		}
	}
	add(0x01, "none")
	add(0x02, "MD2")
	add(0x04, "MD5")
	add(0x10, "password")
	add(0x20, "OEM")
	r.AnonymousLogin = flags&0x01 != 0
	r.NullUsers = flags&0x02 != 0
	r.NonNullUsers = flags&0x04 != 0
	r.UserAuthDisabled = flags&0x08 != 0
	r.PerMessageAuthDisabled = flags&0x10 != 0
	r.KGSet = flags&0x20 != 0
	r.IPMI15 = true
	if auth&0x80 != 0 { // extended (IPMI v2.0) data present
		r.IPMI15 = data[4]&0x01 != 0
		r.IPMI20 = data[4]&0x02 != 0
	}
	if len(data) >= 8 {
		oem := int(data[5]) | int(data[6])<<8 | int(data[7])<<16
		if oem != 0 {
			r.OEMID = oem
			r.Vendor = vendors[oem]
			if r.Vendor == "" {
				r.Vendor = "enterprise " + strconv.Itoa(oem)
			}
		}
	}
	return r, nil
}

// Scan probes host:port.
func Scan(ctx context.Context, host string, port int, o Options) (*model.IPMIResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	wait := o.Timeout
	if wait > 3*time.Second {
		wait = 3 * time.Second
	}
	var lastErr error = errors.New("no IPMI response")
	for attempt := 0; attempt < 2; attempt++ {
		dctx, cancel := context.WithTimeout(ctx, o.Timeout)
		var c net.Conn
		var err error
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
		_, err = c.Write(Request())
		buf := make([]byte, 1024)
		var n int
		if err == nil {
			n, err = c.Read(buf)
		}
		c.Close()
		if err != nil {
			if strings.Contains(err.Error(), "connection refused") {
				return nil, errors.New("UDP port closed (ICMP port unreachable)")
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		r, err := Parse(buf[:n])
		if err == nil {
			return r, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
