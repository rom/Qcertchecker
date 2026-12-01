// Package vncscan reads what a VNC (RFB, RFC 6143) server offers before
// authentication: its protocol version and security types, and for
// VeNCrypt the TLS/X.509 subtypes. This is the same pre-authentication
// handshake every VNC client performs (and nmap's vnc-info uses); the
// scanner never authenticates and closes after reading the lists.
package vncscan

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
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

// Security type ratings.
const (
	NoAuth      = "no authentication"
	Cleartext   = "weak, unencrypted"
	AnonTLS     = "anonymous TLS"
	CertTLS     = "certificate TLS"
	Proprietary = "proprietary encryption"
)

type secInfo struct{ name, rating string }

var secTypes = map[int]secInfo{
	1:   {"None", NoAuth},
	2:   {"VNC Authentication (DES challenge)", Cleartext},
	5:   {"RA2 (RealVNC)", Proprietary},
	6:   {"RA2ne (RealVNC, session not encrypted)", Cleartext},
	13:  {"RA2_256 (RealVNC)", Proprietary},
	16:  {"Tight", Cleartext},
	17:  {"Ultra", Cleartext},
	18:  {"TLS (anonymous)", AnonTLS},
	19:  {"VeNCrypt", ""},
	22:  {"XVP", Cleartext},
	30:  {"Apple Remote Desktop (DH)", Proprietary},
	35:  {"Apple macOS authentication", Proprietary},
	113: {"MS-Logon II (UltraVNC, DH)", Proprietary},
	129: {"Unix Login (TigerVNC, clear-text password)", Cleartext},
}

var vencrypt = map[uint32]secInfo{
	256: {"Plain (clear-text password)", Cleartext},
	257: {"TLSNone", NoAuth},
	258: {"TLSVnc", AnonTLS},
	259: {"TLSPlain", AnonTLS},
	260: {"X509None", NoAuth},
	261: {"X509Vnc", CertTLS},
	262: {"X509Plain", CertTLS},
	263: {"TLSSASL", AnonTLS},
	264: {"X509SASL", CertTLS},
}

// Describe names and rates a security type.
func Describe(id int) model.VNCSecurity {
	if s, ok := secTypes[id]; ok {
		return model.VNCSecurity{ID: id, Name: s.name, Rating: s.rating}
	}
	return model.VNCSecurity{ID: id, Name: "type " + strconv.Itoa(id), Rating: "unknown"}
}

func describeVeNCrypt(id uint32) model.VNCSecurity {
	if s, ok := vencrypt[id]; ok {
		return model.VNCSecurity{ID: int(id), Name: "VeNCrypt " + s.name, Rating: s.rating}
	}
	return model.VNCSecurity{ID: int(id), Name: fmt.Sprintf("VeNCrypt subtype %d", id), Rating: "unknown"}
}

func dial(ctx context.Context, addr string, o Options) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	if o.Dial != nil {
		return o.Dial(dctx, "tcp", addr)
	}
	var d net.Dialer
	return d.DialContext(dctx, "tcp", addr)
}

func readReason(r io.Reader) string {
	var l [4]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return ""
	}
	n := binary.BigEndian.Uint32(l[:])
	if n > 4096 {
		n = 4096
	}
	b := make([]byte, n)
	io.ReadFull(r, b)
	return string(b)
}

// Scan reads the server's version and security types.
func Scan(ctx context.Context, host string, port int, o Options) (*model.VNCResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	c, err := dial(ctx, addr, o)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(o.Timeout))
	br := bufio.NewReader(c)
	var ver [12]byte
	if _, err := io.ReadFull(br, ver[:]); err != nil {
		return nil, fmt.Errorf("no RFB greeting: %w", err)
	}
	s := string(ver[:])
	if !strings.HasPrefix(s, "RFB ") || s[11] != '\n' {
		return nil, errors.New("not a VNC (RFB) server")
	}
	major, _ := strconv.Atoi(s[4:7])
	minor, _ := strconv.Atoi(s[8:11])
	res := &model.VNCResult{Version: fmt.Sprintf("%d.%d", major, minor)}
	// Answer with the highest version both support (3.3, 3.7 or 3.8).
	cm := 8
	switch {
	case major > 3:
	case minor >= 8:
	case minor >= 7:
		cm = 7
	default:
		cm = 3
	}
	if _, err := fmt.Fprintf(c, "RFB 003.%03d\n", cm); err != nil {
		return nil, err
	}
	if cm == 3 {
		var t [4]byte
		if _, err := io.ReadFull(br, t[:]); err != nil {
			return nil, err
		}
		id := int(binary.BigEndian.Uint32(t[:]))
		if id == 0 {
			res.Error = readReason(br)
			return res, nil
		}
		res.Security = []model.VNCSecurity{Describe(id)}
		return res, nil
	}
	n, err := br.ReadByte()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		res.Error = readReason(br)
		return res, nil
	}
	types := make([]byte, n)
	if _, err := io.ReadFull(br, types); err != nil {
		return nil, err
	}
	hasVeNCrypt := false
	for _, t := range types {
		if t == 19 {
			hasVeNCrypt = true
			continue
		}
		res.Security = append(res.Security, Describe(int(t)))
	}
	if hasVeNCrypt {
		// Select VeNCrypt only to read its subtype list (version 0.2).
		sub, err := veNCryptSubtypes(c, br)
		if err != nil {
			res.Security = append(res.Security, model.VNCSecurity{ID: 19, Name: "VeNCrypt (subtypes unknown: " + err.Error() + ")", Rating: "unknown"})
		}
		for _, st := range sub {
			res.Security = append(res.Security, describeVeNCrypt(st))
		}
	}
	return res, nil
}

func veNCryptSubtypes(c net.Conn, br *bufio.Reader) ([]uint32, error) {
	if _, err := c.Write([]byte{19}); err != nil {
		return nil, err
	}
	var v [2]byte
	if _, err := io.ReadFull(br, v[:]); err != nil {
		return nil, err
	}
	if v[0] == 0 && v[1] < 2 {
		return nil, fmt.Errorf("VeNCrypt %d.%d", v[0], v[1])
	}
	if _, err := c.Write([]byte{0, 2}); err != nil {
		return nil, err
	}
	ack, err := br.ReadByte()
	if err != nil || ack != 0 {
		return nil, errors.New("VeNCrypt version refused")
	}
	n, err := br.ReadByte()
	if err != nil {
		return nil, err
	}
	b := make([]byte, 4*int(n))
	if _, err := io.ReadFull(br, b); err != nil {
		return nil, err
	}
	var out []uint32
	for i := 0; i < len(b); i += 4 {
		out = append(out, binary.BigEndian.Uint32(b[i:]))
	}
	return out, nil
}
