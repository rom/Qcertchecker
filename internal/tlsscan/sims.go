package tlsscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
	"github.com/rom/qcertchecker/internal/tlsreg"
)

// clientProfile approximates a real client's ClientHello: its protocol
// versions, cipher-suite preference and key-exchange groups. The lists
// follow each client's published defaults; extensions are generic.
type clientProfile struct {
	name    string
	max     uint16 // highest version
	ciphers []uint16
	groups  []uint16
	noExts  bool
}

var (
	chromeSuites  = []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	firefoxSuites = []uint16{0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	safariSuites  = []uint16{0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a}
	goSuites      = []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	opensslSuites = []uint16{0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0x009f, 0xcca9, 0xcca8, 0xccaa, 0xc02b, 0xc02f, 0x009e, 0xc024, 0xc028, 0x006b, 0xc023, 0xc027, 0x0067, 0xc00a, 0xc014, 0x0039, 0xc009, 0xc013, 0x0033, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f}
	javaSuites    = []uint16{0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xcca8, 0xc02f, 0x009f, 0xccaa, 0x00a3, 0x009e, 0x00a2, 0xc024, 0xc028, 0xc023, 0xc027, 0x006b, 0x006a, 0x0067, 0x0040, 0xc00a, 0xc014, 0xc009, 0xc013, 0x0039, 0x0038, 0x0033, 0x0032, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f}
	android44     = []uint16{0xc02b, 0xc02f, 0x009e, 0xc00a, 0xc009, 0xc013, 0xc014, 0xc007, 0xc011, 0x0033, 0x0032, 0x0039, 0x009c, 0x002f, 0x0035, 0x000a, 0x0005, 0x0004}
	ie11win7      = []uint16{0xc028, 0xc027, 0xc014, 0xc013, 0x009f, 0x009e, 0x0039, 0x0033, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f, 0xc02c, 0xc02b, 0xc024, 0xc023, 0xc00a, 0xc009, 0x006a, 0x0040, 0x0038, 0x0032, 0x000a, 0x0013}
	winXP         = []uint16{0x0004, 0x0005, 0x000a, 0x0009, 0x0064, 0x0062, 0x0003, 0x0006, 0x0013, 0x0012, 0x0063}
)

func tls12Only(s []uint16) []uint16 {
	var out []uint16
	for _, x := range s {
		if !tlsreg.IsTLS13Suite(x) {
			out = append(out, x)
		}
	}
	return out
}

var clientProfiles = []clientProfile{
	{name: "Chrome 131 / Edge 131", max: tlsreg.VersionTLS13, ciphers: chromeSuites, groups: []uint16{4588, 29, 23, 24}},
	{name: "Firefox 133", max: tlsreg.VersionTLS13, ciphers: firefoxSuites, groups: []uint16{4588, 29, 23, 24, 25, 256, 257}},
	{name: "Safari 18 (macOS 15 / iOS 18)", max: tlsreg.VersionTLS13, ciphers: safariSuites, groups: []uint16{29, 23, 24, 25}},
	{name: "Go 1.24+ (crypto/tls)", max: tlsreg.VersionTLS13, ciphers: goSuites, groups: []uint16{4588, 29, 23, 24, 25}},
	{name: "OpenSSL 3.5 (curl, wget, Python)", max: tlsreg.VersionTLS13, ciphers: opensslSuites, groups: []uint16{4588, 29, 23, 30, 25, 24, 256, 257, 258, 259, 260}},
	{name: "OpenSSL 1.1.1 / 3.0", max: tlsreg.VersionTLS13, ciphers: opensslSuites, groups: []uint16{29, 23, 30, 25, 24}},
	{name: "Java 21", max: tlsreg.VersionTLS13, ciphers: javaSuites, groups: []uint16{29, 30, 23, 24, 25, 256, 257, 258, 259, 260}},
	{name: "Java 8", max: tlsreg.VersionTLS12, ciphers: tls12Only(javaSuites), groups: []uint16{23, 24, 25, 29}},
	{name: "Android 4.4", max: tlsreg.VersionTLS12, ciphers: android44, groups: []uint16{23, 24, 25}},
	{name: "IE 11 / Windows 7", max: tlsreg.VersionTLS12, ciphers: ie11win7, groups: []uint16{23, 24}},
	{name: "IE 8 / Windows XP", max: tlsreg.VersionTLS10, ciphers: winXP, noExts: true},
	{name: "IE 6 / Windows XP (SSLv3)", max: tlsreg.VersionSSL3, ciphers: winXP, noExts: true},
}

// simulate runs every client profile against the server.
func (s *Scanner) simulate(ctx context.Context) []model.ClientSim {
	var out []model.ClientSim
	for _, p := range clientProfiles {
		if ctx.Err() != nil {
			break
		}
		cfg := helloConfig{version: p.max, ciphers: p.ciphers, groups: p.groups, sigAlgs: allSigAlgs(), noExtensions: p.noExts, renegSCSV: p.noExts}
		if p.max == tlsreg.VersionTLS13 {
			cfg.version = tlsreg.VersionTLS12
			cfg.versions = []uint16{tlsreg.VersionTLS13, tlsreg.VersionTLS12}
			cfg.keyShareX25519 = true
		}
		sim := model.ClientSim{Client: p.name}
		resp, err := s.probeStable(ctx, cfg)
		switch {
		case err != nil:
			sim.Error = "connection failed: " + err.Error()
		case resp.alert:
			sim.Error = fmt.Sprintf("handshake refused (alert %d): no common protocol or cipher", resp.alertDesc)
		case resp.version > p.max || resp.version < tlsreg.VersionSSL3:
			sim.Error = "server chose an unsupported version " + tlsreg.VersionName(resp.version)
		default:
			sim.Protocol = tlsreg.VersionName(resp.version)
			sim.Cipher = tlsreg.SuiteName(resp.cipher)
			switch {
			case resp.hasGroup:
				g := tlsreg.DescribeGroup(resp.group, "")
				sim.Group, sim.Quantum = g.Name, g.Quantum
			case resp.dhBits > 0:
				sim.Group, sim.Quantum = fmt.Sprintf("DH %d bits", resp.dhBits), model.QuantumVulnerable
			case strings.Contains(sim.Cipher, "_RSA_WITH_"):
				sim.Group, sim.Quantum = "RSA key transport", model.QuantumVulnerable
			}
		}
		out = append(out, sim)
	}
	return out
}

// probeHTTP issues one GET / over TLS and records security headers.
func (s *Scanner) probeHTTP(ctx context.Context) *model.HTTPInfo {
	info := &model.HTTPInfo{}
	c, err := s.dial(ctx)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{ServerName: s.opts.SNI, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS10})
	tc.SetDeadline(time.Now().Add(s.opts.Timeout))
	if err := tc.HandshakeContext(ctx); err != nil {
		info.Error = "TLS handshake: " + err.Error()
		return info
	}
	host := s.opts.SNI
	if host == "" {
		host = s.host
	}
	fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: qcertchecker\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate, br\r\nConnection: close\r\n\r\n", host)
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		info.Error = "HTTP: " + err.Error()
		return info
	}
	resp.Body.Close()
	info.Status = resp.StatusCode
	info.Server = resp.Header.Get("Server")
	info.ContentEncoding = resp.Header.Get("Content-Encoding")
	info.HPKP = resp.Header.Get("Public-Key-Pins") != ""
	info.AltSvc = resp.Header.Get("Alt-Svc")
	if h := resp.Header.Get("Strict-Transport-Security"); h != "" {
		info.HSTS = h
		for _, part := range strings.Split(h, ";") {
			kv := strings.TrimSpace(strings.ToLower(part))
			switch {
			case strings.HasPrefix(kv, "max-age="):
				info.HSTSMaxAge, _ = strconv.ParseInt(strings.Trim(kv[8:], `"`), 10, 64)
			case kv == "includesubdomains":
				info.HSTSSubdomains = true
			case kv == "preload":
				info.HSTSPreload = true
			}
		}
	}
	return info
}
