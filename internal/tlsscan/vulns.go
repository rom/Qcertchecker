package tlsscan

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
	"github.com/rom/qcertchecker/internal/tlsreg"
)

// Active vulnerability probes. Each opens fresh connections, sends a
// deliberately malformed or out-of-order message after the server's first
// flight, and classifies the reaction. Response data is never stored.

// openFlight connects, sends a ClientHello and reads the first flight,
// returning the still-open connection for follow-up messages.
func (s *Scanner) openFlight(ctx context.Context, cfg helloConfig) (net.Conn, *serverResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	c, err := s.dial(ctx)
	if err != nil {
		return nil, nil, errConnect{err}
	}
	if cfg.sni == "" {
		cfg.sni = s.opts.SNI
	}
	if len(cfg.alpn) == 0 {
		cfg.alpn = s.opts.ALPN
	}
	rec, err := buildClientHello(cfg)
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	c.SetWriteDeadline(time.Now().Add(s.opts.Timeout))
	if _, err := c.Write(rec); err != nil {
		c.Close()
		return nil, nil, err
	}
	resp, err := readServerFlight(c, time.Now().Add(s.opts.Timeout))
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	return c, resp, nil
}

func record(typ uint8, v uint16, body []byte) []byte {
	out := []byte{typ, byte(v >> 8), byte(v), byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

// reaction reads the server's next record and summarises it as a short
// signature string ("alert:20", "eof", "timeout", "record:24", …).
func reaction(c net.Conn, wait time.Duration) string {
	c.SetReadDeadline(time.Now().Add(wait))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		var ne net.Error
		switch {
		case errors.As(err, &ne) && ne.Timeout():
			return "timeout"
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return "eof"
		case strings.Contains(err.Error(), "reset"):
			return "reset"
		}
		return "error"
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	body := make([]byte, n)
	io.ReadFull(c, body)
	if hdr[0] == recordAlert && len(body) >= 2 {
		return fmt.Sprintf("alert:%d", body[1])
	}
	return fmt.Sprintf("record:%d", hdr[0])
}

func (s *Scanner) probeWait() time.Duration {
	w := s.opts.Timeout
	if w > 4*time.Second {
		w = 4 * time.Second
	}
	return w
}

func vuln(id, name, cve string, sev model.Severity) model.Vulnerability {
	return model.Vulnerability{ID: id, Name: name, CVE: cve, Severity: sev, Active: true, Status: model.VulnNotTested}
}

// legacyHello returns a ≤TLS 1.2 hello for version v offering every legacy suite.
func (s *Scanner) legacyHello(v uint16) helloConfig { return s.helloFor(v, tlsreg.LegacySuites()) }

// testHeartbleed sends a heartbeat request whose declared payload length
// (64 bytes) exceeds the actual payload (none). A patched server silently
// drops it (RFC 6520 §4); a vulnerable one echoes 64 bytes of its memory,
// which is discarded unread.
func (s *Scanner) testHeartbleed(ctx context.Context, v uint16) model.Vulnerability {
	r := vuln("heartbleed", "Heartbleed", "CVE-2014-0160", model.SevCritical)
	c, resp, err := s.openFlight(ctx, s.legacyHello(v))
	if err != nil || resp.alert || resp.version != v {
		r.Status, r.Detail = model.VulnInconclusive, "handshake failed"
		return r
	}
	defer c.Close()
	if !resp.hasExt(extHeartbeat) {
		r.Status, r.Detail = model.VulnNotVulnerable, "heartbeat extension not enabled"
		return r
	}
	c.SetWriteDeadline(time.Now().Add(s.opts.Timeout))
	c.Write(record(24, v, []byte{0x01, 0x00, 0x40}))
	switch sig := reaction(c, s.probeWait()); {
	case sig == "record:24":
		r.Status, r.Detail = model.VulnVulnerable, "server answered a heartbeat with a forged length, leaking process memory"
	default:
		r.Status, r.Detail = model.VulnNotVulnerable, "malformed heartbeat ignored ("+sig+")"
	}
	return r
}

// testCCSInjection sends ChangeCipherSpec straight after the server's
// first flight, before any key exchange. A patched server rejects it with
// unexpected_message; vulnerable OpenSSL (CVE-2014-0224) accepts it and
// later fails decryption of the next record.
func (s *Scanner) testCCSInjection(ctx context.Context, v uint16) model.Vulnerability {
	r := vuln("ccs-injection", "OpenSSL CCS injection", "CVE-2014-0224", model.SevCritical)
	c, resp, err := s.openFlight(ctx, s.legacyHello(v))
	if err != nil || resp.alert || resp.version != v {
		r.Status, r.Detail = model.VulnInconclusive, "handshake failed"
		return r
	}
	defer c.Close()
	c.SetWriteDeadline(time.Now().Add(s.opts.Timeout))
	c.Write(record(recordChangeCipher, v, []byte{1}))
	sig := reaction(c, s.probeWait())
	switch {
	case strings.HasPrefix(sig, "alert:"), sig == "eof", sig == "reset":
		r.Status, r.Detail = model.VulnNotVulnerable, "early ChangeCipherSpec rejected ("+sig+")"
		return r
	}
	// No reaction: the CCS may have been accepted. A second CCS is now
	// interpreted as an encrypted record by a vulnerable server.
	c.SetWriteDeadline(time.Now().Add(s.opts.Timeout))
	c.Write(record(recordChangeCipher, v, []byte{1}))
	sig2 := reaction(c, s.probeWait())
	switch sig2 {
	case "alert:20", "alert:21":
		r.Status, r.Detail = model.VulnVulnerable, "early ChangeCipherSpec accepted; next record treated as encrypted ("+sig2+")"
	case "eof", "reset", "alert:10":
		r.Status, r.Detail = model.VulnNotVulnerable, "early ChangeCipherSpec rejected ("+sig+", then "+sig2+")"
	default:
		r.Status, r.Detail = model.VulnInconclusive, "no clear reaction to an early ChangeCipherSpec ("+sig+", "+sig2+")"
	}
	return r
}

// testROBOT checks for a Bleichenbacher padding oracle (ROBOT) in RSA key
// exchange: it sends ClientKeyExchange messages whose RSA plaintexts are
// correctly and incorrectly PKCS#1-padded, each followed by CCS and a bogus
// Finished. A safe server reacts identically to all of them.
func (s *Scanner) testROBOT(ctx context.Context, v uint16) model.Vulnerability {
	r := vuln("robot", "ROBOT (Bleichenbacher oracle)", "CVE-2017-13099", model.SevCritical)
	var rsaSuites []uint16
	for _, id := range tlsreg.LegacySuites() {
		if strings.HasPrefix(tlsreg.SuiteName(id), "TLS_RSA_WITH_") && !strings.Contains(tlsreg.SuiteName(id), "NULL") {
			rsaSuites = append(rsaSuites, id)
		}
	}
	cfg := s.helloFor(v, rsaSuites)
	// First connection: learn the key.
	c, resp, err := s.openFlight(ctx, cfg)
	if err != nil || resp.alert || resp.version != v {
		r.Status, r.Detail = model.VulnNotVulnerable, "RSA key exchange not supported"
		return r
	}
	c.Close()
	if len(resp.certs) == 0 {
		r.Status, r.Detail = model.VulnInconclusive, "no certificate received"
		return r
	}
	cert, err := x509.ParseCertificate(resp.certs[0])
	if err != nil {
		r.Status, r.Detail = model.VulnInconclusive, "certificate unparseable"
		return r
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		r.Status, r.Detail = model.VulnNotVulnerable, "certificate key is not RSA"
		return r
	}
	k := (pub.N.BitLen() + 7) / 8
	if k < 64 {
		r.Status, r.Detail = model.VulnInconclusive, "RSA key too small to test"
		return r
	}
	vectors := robotVectors(k, v)
	try := func(m []byte) string {
		c, resp, err := s.openFlight(ctx, cfg)
		if err != nil || resp.alert || resp.version != v {
			return "handshake-failed"
		}
		defer c.Close()
		ct := new(big.Int).Exp(new(big.Int).SetBytes(m), big.NewInt(int64(pub.E)), pub.N).FillBytes(make([]byte, k))
		cke := []byte{16, byte((len(ct) + 2) >> 16), byte((len(ct) + 2) >> 8), byte(len(ct) + 2), byte(len(ct) >> 8), byte(len(ct))}
		cke = append(cke, ct...)
		fin := make([]byte, 40)
		rand.Read(fin)
		out := append(record(recordHandshake, v, cke), record(recordChangeCipher, v, []byte{1})...)
		out = append(out, record(recordHandshake, v, fin)...)
		c.SetWriteDeadline(time.Now().Add(s.opts.Timeout))
		if _, err := c.Write(out); err != nil {
			return "write-failed"
		}
		return reaction(c, s.probeWait())
	}
	sigs := make([]string, len(vectors))
	for i, vec := range vectors {
		if ctx.Err() != nil {
			return r
		}
		sigs[i] = try(vec.m)
	}
	if allEqual(sigs) {
		r.Status, r.Detail = model.VulnNotVulnerable, "identical reaction ("+sigs[0]+") to valid and invalid PKCS#1 padding"
		return r
	}
	// Confirm: a real oracle reproduces.
	again := make([]string, len(vectors))
	for i, vec := range vectors {
		again[i] = try(vec.m)
	}
	var diff []string
	for i := range vectors {
		diff = append(diff, vectors[i].name+"="+sigs[i])
	}
	if strings.Join(sigs, ",") == strings.Join(again, ",") {
		r.Status, r.Detail = model.VulnVulnerable, "server reacts differently depending on RSA padding: "+strings.Join(diff, ", ")
	} else {
		r.Status, r.Detail = model.VulnInconclusive, "reactions differ but are not reproducible (network noise?): "+strings.Join(diff, ", ")
	}
	return r
}

type robotVector struct {
	name string
	m    []byte
}

// robotVectors builds the PKCS#1 v1.5 plaintexts of the ROBOT paper.
func robotVectors(k int, v uint16) []robotVector {
	pad := func(n int) []byte {
		b := make([]byte, n)
		rand.Read(b)
		for i := range b {
			for b[i] == 0 {
				var x [1]byte
				rand.Read(x[:])
				b[i] = x[0]
			}
		}
		return b
	}
	pms := func(ver uint16) []byte {
		b := make([]byte, 48)
		rand.Read(b)
		b[0], b[1] = byte(ver>>8), byte(ver)
		return b
	}
	build := func(prefix []byte, ps []byte, sep bool, body []byte) []byte {
		m := append(append([]byte{}, prefix...), ps...)
		if sep {
			m = append(m, 0)
		}
		m = append(m, body...)
		if len(m) > k {
			m = m[:k]
		}
		for len(m) < k {
			m = append(m, 1)
		}
		return m
	}
	psLen := k - 3 - 48
	valid := build([]byte{0, 2}, pad(psLen), true, pms(v))
	wrongStart := build([]byte{0x41, 0x17}, pad(psLen), true, pms(v))
	ps := pad(psLen)
	ps[8] = 0 // separator too early: premaster has the wrong length
	earlyZero := build([]byte{0, 2}, ps, false, append([]byte{0x11}, pms(v)...))
	noZero := build([]byte{0, 2}, pad(psLen+1), false, pms(v)[1:])
	wrongVersion := build([]byte{0, 2}, pad(psLen), true, pms(0x0202))
	return []robotVector{{"valid", valid}, {"bad-prefix", wrongStart}, {"early-zero", earlyZero}, {"no-zero", noZero}, {"bad-version", wrongVersion}}
}

func allEqual(s []string) bool {
	for _, x := range s[1:] {
		if x != s[0] {
			return false
		}
	}
	return true
}

// testVersionIntolerance offers an unknown future version (0x0305) ahead
// of TLS 1.3 and 1.2 in supported_versions (plus a ClientHello legacy
// version of TLS 1.2). A correct server picks the highest version it knows;
// an intolerant one aborts, which pushes clients into insecure fallbacks.
func (s *Scanner) testVersionIntolerance(ctx context.Context, best uint16) model.Vulnerability {
	r := model.Vulnerability{ID: "version-intolerance", Name: "TLS version intolerance", Severity: model.SevLow, Active: true}
	cfg := s.helloFor(tlsreg.VersionTLS12, append(tlsreg.TLS13Suites(), tlsreg.LegacySuites()...))
	cfg.versions = []uint16{0x0305, tlsreg.VersionTLS13, tlsreg.VersionTLS12, tlsreg.VersionTLS11, tlsreg.VersionTLS10}
	cfg.keyShareX25519 = true
	cfg.groups = append(pqFirstGroups(), classicalGroups...)
	resp, err := s.probeStable(ctx, cfg)
	switch {
	case err == nil && !resp.alert && resp.version >= tlsreg.VersionSSL3 && resp.version <= tlsreg.VersionTLS13:
		r.Status, r.Detail = model.VulnNotVulnerable, "a ClientHello also offering unknown version 0x0305 was answered with "+tlsreg.VersionName(resp.version)
	case err == nil && resp.alert:
		r.Status, r.Detail = model.VulnVulnerable, fmt.Sprintf("server aborted (alert %d) when an unknown future version was offered; clients may fall back insecurely", resp.alertDesc)
	default:
		r.Status, r.Detail = model.VulnVulnerable, "server dropped the connection when an unknown future version was offered"
	}
	_ = best
	return r
}

// testGREASE sends a hello sprinkled with RFC 8701 GREASE values (unknown
// cipher, group, version and extension), which must be ignored.
func (s *Scanner) testGREASE(ctx context.Context, top uint16) model.Vulnerability {
	r := model.Vulnerability{ID: "grease", Name: "GREASE / unknown-value intolerance", Severity: model.SevLow, Active: true}
	ciphers := tlsreg.LegacySuites()
	if top == tlsreg.VersionTLS13 {
		ciphers = tlsreg.TLS13Suites()
	}
	cfg := s.helloFor(top, ciphers)
	cfg.grease = true
	resp, err := s.probeStable(ctx, cfg)
	if accepted(resp, err, top) {
		r.Status, r.Detail = model.VulnNotVulnerable, "GREASE values ignored as required"
	} else {
		r.Status, r.Detail = model.VulnVulnerable, "server rejected a ClientHello containing reserved GREASE values; future TLS extensions may break"
	}
	return r
}

// ActiveVulnerabilities runs the active probes appropriate for the
// supported protocols. intrusive enables Heartbleed, CCS injection and ROBOT.
func (s *Scanner) activeVulnerabilities(ctx context.Context, supported map[uint16]*serverResponse, intrusive bool) []model.Vulnerability {
	var legacy uint16
	for _, v := range []uint16{tlsreg.VersionTLS12, tlsreg.VersionTLS11, tlsreg.VersionTLS10, tlsreg.VersionSSL3} {
		if _, ok := supported[v]; ok {
			legacy = v
			break
		}
	}
	top := legacy
	if _, ok := supported[tlsreg.VersionTLS13]; ok {
		top = tlsreg.VersionTLS13
	}
	var out []model.Vulnerability
	notTested := func(id, name, cve string, sev model.Severity, why string) {
		out = append(out, model.Vulnerability{ID: id, Name: name, CVE: cve, Severity: sev, Active: true, Status: model.VulnNotTested, Detail: why})
	}
	switch {
	case legacy == 0:
		for _, x := range [][3]string{{"heartbleed", "Heartbleed", "CVE-2014-0160"}, {"ccs-injection", "OpenSSL CCS injection", "CVE-2014-0224"}, {"robot", "ROBOT (Bleichenbacher oracle)", "CVE-2017-13099"}} {
			out = append(out, model.Vulnerability{ID: x[0], Name: x[1], CVE: x[2], Severity: model.SevCritical, Active: true, Status: model.VulnNotVulnerable, Detail: "only TLS 1.3 is offered"})
		}
	case !intrusive:
		notTested("heartbleed", "Heartbleed", "CVE-2014-0160", model.SevCritical, "skipped (safe mode)")
		notTested("ccs-injection", "OpenSSL CCS injection", "CVE-2014-0224", model.SevCritical, "skipped (safe mode)")
		notTested("robot", "ROBOT (Bleichenbacher oracle)", "CVE-2017-13099", model.SevCritical, "skipped (safe mode)")
	default:
		s.logf("vulnerability probes (Heartbleed, CCS, ROBOT)")
		out = append(out, s.testHeartbleed(ctx, legacy), s.testCCSInjection(ctx, legacy), s.testROBOT(ctx, legacy))
	}
	if top != 0 && top != tlsreg.VersionSSL3 {
		out = append(out, s.testGREASE(ctx, top))
	}
	if legacy >= tlsreg.VersionTLS10 {
		out = append(out, s.testVersionIntolerance(ctx, legacy))
	}
	return out
}
