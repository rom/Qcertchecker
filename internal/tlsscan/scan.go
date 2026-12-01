// Package tlsscan probes a TLS (or STARTTLS) endpoint with hand-built
// ClientHellos to enumerate protocol versions, cipher suites, key-exchange
// groups (including post-quantum hybrids) and signature schemes, and
// retrieves the certificate chain(s). Only the first server flight is ever
// read, so no handshake is completed and no application data is sent.
package tlsscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rom/qcertchecker/internal/certinfo"
	"github.com/rom/qcertchecker/internal/chaincheck"
	"github.com/rom/qcertchecker/internal/model"
	"github.com/rom/qcertchecker/internal/pkicheck"
	"github.com/rom/qcertchecker/internal/tlsreg"
)

// Options configure a TLS scan.
type Options struct {
	// SNI is the server name to send (defaults to Host when it is a name).
	SNI string
	// StartTLS names a plaintext upgrade dialect ("smtp", "imap"…) or "".
	StartTLS string
	// Timeout bounds every individual connection.
	Timeout time.Duration
	// Quick skips per-suite enumeration, client simulations and active
	// vulnerability probes (protocols, groups and certificates are still
	// collected).
	Quick bool
	// Safe skips intrusive probes (Heartbleed, CCS injection, ROBOT) that
	// send malformed messages.
	Safe bool
	// ProbeHTTP requests GET / to collect HSTS and compression headers.
	// When false, the probe still runs if the server negotiates an HTTP
	// ALPN protocol.
	ProbeHTTP bool
	// OCSP / CRL query the leaf's revocation status live; CT summarises its
	// SCTs; CrtshDays > 0 also searches crt.sh for recent issuance.
	OCSP, CRL, CT bool
	CrtshDays     int
	// ALPN is offered in every ClientHello, for services that refuse
	// clients without their protocol (e.g. "ntske/1" for NTS-KE).
	ALPN []string
	// NoHTTP disables the HTTP probe entirely (e.g. TLS tunnelled through
	// OpenVPN's control channel).
	NoHTTP bool
	// ExpiryWarnDays / ExpiryCritDays are the soft and hard certificate
	// expiry limits (see certinfo.Options).
	ExpiryWarnDays, ExpiryCritDays int
	// FetchAIA downloads missing intermediates from the AIA caIssuers URL.
	FetchAIA bool
	// Roots overrides the system trust store (tests).
	Roots *x509.CertPool
	// Now overrides the clock for certificate checks (tests).
	Now time.Time
	// Log receives progress lines.
	Log func(string)
	// Dial overrides net.Dialer (tests, proxies).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Scanner probes one endpoint.
type Scanner struct {
	host  string
	addr  string
	opts  Options
	conns atomic.Int32
	// tlsSCTs are SCTs received in the TLS extension (crypto/tls handshake).
	tlsSCTs [][]byte
}

// New creates a scanner for host:port. ip, when non-empty, is dialled instead
// of resolving host (so SNI and the dialled address may differ).
func New(host, ip string, port int, opts Options) *Scanner {
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	if opts.SNI == "" && net.ParseIP(host) == nil {
		opts.SNI = host
	}
	dialHost := host
	if ip != "" {
		dialHost = ip
	}
	return &Scanner{host: host, addr: net.JoinHostPort(dialHost, strconv.Itoa(port)), opts: opts}
}

// Connections reports how many TCP connections the scan has made.
func (s *Scanner) Connections() int { return int(s.conns.Load()) }

func (s *Scanner) logf(format string, a ...any) {
	if s.opts.Log != nil {
		s.opts.Log(fmt.Sprintf(format, a...))
	}
}

func (s *Scanner) now() time.Time {
	if s.opts.Now.IsZero() {
		return time.Now()
	}
	return s.opts.Now
}

// dial opens a TCP connection and performs any STARTTLS dialogue.
func (s *Scanner) dial(ctx context.Context) (net.Conn, error) {
	s.conns.Add(1)
	dctx, cancel := context.WithTimeout(ctx, s.opts.Timeout)
	defer cancel()
	var c net.Conn
	var err error
	if s.opts.Dial != nil {
		c, err = s.opts.Dial(dctx, "tcp", s.addr)
	} else {
		var d net.Dialer
		c, err = d.DialContext(dctx, "tcp", s.addr)
	}
	if err != nil {
		return nil, err
	}
	if s.opts.StartTLS != "" {
		if err := startTLS(c, s.opts.StartTLS, s.host, time.Now().Add(s.opts.Timeout)); err != nil {
			c.Close()
			return nil, fmt.Errorf("starttls %s: %w", s.opts.StartTLS, err)
		}
	}
	return c, nil
}

// errConnect wraps dial failures so callers can tell "service unreachable"
// from "server rejected this hello".
type errConnect struct{ err error }

func (e errConnect) Error() string { return e.err.Error() }
func (e errConnect) Unwrap() error { return e.err }

// probe sends one ClientHello and reads the server's first flight. A nil
// response with nil error never happens; rejection is reported as a
// response with alert=true or as an error.
func (s *Scanner) probe(ctx context.Context, cfg helloConfig) (*serverResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, err := s.dial(ctx)
	if err != nil {
		return nil, errConnect{err}
	}
	defer c.Close()
	if cfg.sni == "" {
		cfg.sni = s.opts.SNI
	}
	if len(cfg.alpn) == 0 {
		cfg.alpn = s.opts.ALPN
	}
	rec, err := buildClientHello(cfg)
	if err != nil {
		return nil, err
	}
	c.SetWriteDeadline(time.Now().Add(s.opts.Timeout))
	if _, err := c.Write(rec); err != nil {
		return nil, err
	}
	return readServerFlight(c, time.Now().Add(s.opts.Timeout))
}

// probeStable is probe with one retry on network errors, so a transient
// reset does not end an enumeration loop early. Alerts are not retried.
func (s *Scanner) probeStable(ctx context.Context, cfg helloConfig) (*serverResponse, error) {
	resp, err := s.probe(ctx, cfg)
	if err != nil && ctx.Err() == nil {
		select {
		case <-time.After(250 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		resp, err = s.probe(ctx, cfg)
	}
	return resp, err
}

// accepted reports whether resp is a ServerHello at exactly version v.
func accepted(resp *serverResponse, err error, v uint16) bool {
	return err == nil && resp != nil && !resp.alert && resp.version == v
}

var classicalGroups = []uint16{29, 23, 24, 25, 30, 26, 27, 28, 22, 21, 19, 256, 257, 258, 259, 260}

func allSigAlgs() []uint16 {
	var out []uint16
	for _, id := range tlsreg.SigSchemes() {
		out = append(out, id)
	}
	return out
}

func sigAlgsStrongFirst() []uint16 {
	var strong, sha1 []uint16
	for _, id := range allSigAlgs() {
		n := tlsreg.SigSchemeName(id)
		if strings.Contains(n, "sha1") || strings.Contains(n, "md5") || strings.Contains(n, "sha224") {
			sha1 = append(sha1, id)
		} else {
			strong = append([]uint16{id}, strong...) // higher code points (SHA-384/512, EdDSA, PSS) first
		}
	}
	return append(strong, sha1...)
}

func (s *Scanner) helloFor(v uint16, ciphers []uint16) helloConfig {
	cfg := helloConfig{version: v, ciphers: ciphers, groups: classicalGroups, sigAlgs: allSigAlgs(), renegSCSV: false}
	switch v {
	case tlsreg.VersionTLS13:
		cfg.version = tlsreg.VersionTLS12
		cfg.tls13 = true
		cfg.keyShareX25519 = true
		cfg.groups = append(pqFirstGroups(), classicalGroups...)
	case tlsreg.VersionSSL3:
		cfg.noExtensions = true
		cfg.renegSCSV = true
	}
	return cfg
}

func pqFirstGroups() []uint16 { return []uint16{4588, 4587, 4589, 25497, 25498, 512, 513, 514} }

// Scan runs the full TLS assessment.
func (s *Scanner) Scan(ctx context.Context) (*model.TLSResult, error) {
	res := &model.TLSResult{SNI: s.opts.SNI, StartTLS: s.opts.StartTLS, ServerOrder: map[string]bool{}}

	// 1. Protocol support, newest first. The first probe doubles as a
	// reachability check.
	supported := map[uint16]*serverResponse{}
	var firstErr error
	reachable := false
	for _, v := range []uint16{tlsreg.VersionTLS13, tlsreg.VersionTLS12, tlsreg.VersionTLS11, tlsreg.VersionTLS10, tlsreg.VersionSSL3} {
		ciphers := tlsreg.LegacySuites()
		if v == tlsreg.VersionTLS13 {
			ciphers = tlsreg.TLS13Suites()
		}
		resp, err := s.probe(ctx, s.helloFor(v, ciphers))
		ps := model.ProtocolSupport{Name: tlsreg.VersionName(v), Version: v}
		var ce errConnect
		switch {
		case errors.As(err, &ce):
			ps.Error = "connect: " + ce.Error()
			if firstErr == nil {
				firstErr = err
			}
		case err != nil:
			if errors.Is(err, errNotTLS) {
				ps.Error = "not TLS"
			}
			reachable = true
		default:
			reachable = true
			if accepted(resp, nil, v) {
				ps.Supported = true
				supported[v] = resp
			}
		}
		res.Protocols = append(res.Protocols, ps)
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
	}
	if !reachable {
		if firstErr != nil {
			return res, firstErr
		}
		return res, errors.New("no response")
	}
	// SSLv2.
	ssl2 := model.ProtocolSupport{Name: "SSLv2", Version: tlsreg.VersionSSL2}
	ssl2Specs, ssl2Cert := s.probeSSLv2(ctx)
	ssl2.Supported = len(ssl2Specs) > 0
	res.Protocols = append([]model.ProtocolSupport{ssl2}, reverse(res.Protocols)...)
	if len(supported) == 0 && !ssl2.Supported {
		for _, p := range res.Protocols {
			if p.Error == "not TLS" {
				return res, errors.New("service does not speak TLS")
			}
		}
		return res, errors.New("no SSL/TLS protocol version accepted (handshake refused)")
	}
	var names []string
	for _, p := range res.Protocols {
		if p.Supported {
			names = append(names, p.Name)
		}
	}
	s.logf("protocols: %s", strings.Join(names, ", "))

	// 2. Cipher suites per protocol.
	for _, v := range []uint16{tlsreg.VersionTLS13, tlsreg.VersionTLS12, tlsreg.VersionTLS11, tlsreg.VersionTLS10, tlsreg.VersionSSL3} {
		first, ok := supported[v]
		if !ok {
			continue
		}
		pname := tlsreg.VersionName(v)
		if s.opts.Quick {
			cs := tlsreg.DescribeSuite(first.cipher, pname)
			cs.KexDetail = kexDetail(first)
			cs.Note = strings.TrimPrefix(cs.Note+"; server's preferred suite (quick mode)", "; ")
			res.CipherSuites = append(res.CipherSuites, cs)
			continue
		}
		suites, order := s.enumerateCiphers(ctx, v)
		res.CipherSuites = append(res.CipherSuites, suites...)
		if order != nil {
			res.ServerOrder[pname] = *order
		}
		s.logf("%s: %d cipher suites", pname, len(suites))
	}
	for _, spec := range ssl2Specs {
		res.CipherSuites = append(res.CipherSuites, tlsreg.DescribeSSLv2(spec))
	}

	// 3. Key-exchange groups.
	res.Groups = s.enumerateGroups(ctx, supported)
	if len(res.Groups) > 0 {
		res.NegotiatedPQ = res.Groups[0].Name
	}
	s.logf("groups: %d supported", len(res.Groups))

	// 4. TLS 1.2 signature schemes (visible in ServerKeyExchange).
	if _, ok := supported[tlsreg.VersionTLS12]; ok && !s.opts.Quick {
		res.SigSchemes = s.enumerateSigSchemes(ctx)
	}

	// 5. Session features from the best legacy handshake.
	s.features(ctx, res, supported)

	// 6. Certificates.
	s.collectCertificates(ctx, res, supported, ssl2Cert)

	if !s.opts.Quick {
		// 7. Client handshake simulations.
		res.Simulations = s.simulate(ctx)
		// 8. Active vulnerability probes.
		res.Vulnerabilities = s.activeVulnerabilities(ctx, supported, !s.opts.Safe)
	}
	// 9. HTTP security headers.
	if (s.opts.ProbeHTTP || len(res.ALPN) > 0) && s.opts.StartTLS == "" && !s.opts.NoHTTP {
		res.HTTP = s.probeHTTP(ctx)
	}
	return res, nil
}

func reverse(p []model.ProtocolSupport) []model.ProtocolSupport {
	out := make([]model.ProtocolSupport, len(p))
	for i := range p {
		out[len(p)-1-i] = p[i]
	}
	return out
}

func kexDetail(r *serverResponse) string {
	switch {
	case r.version == tlsreg.VersionTLS13 && r.hasGroup:
		return tlsreg.GroupName(r.group)
	case r.dhBits > 0:
		return fmt.Sprintf("DH %d bits", r.dhBits)
	case r.hasGroup:
		return "ECDH " + tlsreg.GroupName(r.group)
	}
	return ""
}

func (s *Scanner) probeSSLv2(ctx context.Context) ([]uint32, []byte) {
	c, err := s.dial(ctx)
	if err != nil {
		return nil, nil
	}
	defer c.Close()
	c.SetWriteDeadline(time.Now().Add(s.opts.Timeout))
	if _, err := c.Write(buildSSLv2Hello()); err != nil {
		return nil, nil
	}
	specs, cert, err := readSSLv2ServerHello(c, time.Now().Add(s.opts.Timeout))
	if err != nil {
		return nil, nil
	}
	return specs, cert
}

// enumerateCiphers repeatedly offers the not-yet-accepted suites until the
// server refuses, then checks whether the server imposes its own order.
func (s *Scanner) enumerateCiphers(ctx context.Context, v uint16) ([]model.CipherSuite, *bool) {
	remaining := tlsreg.LegacySuites()
	if v == tlsreg.VersionTLS13 {
		remaining = tlsreg.TLS13Suites()
	}
	pname := tlsreg.VersionName(v)
	var out []model.CipherSuite
	var ids []uint16
	for len(remaining) > 0 && ctx.Err() == nil {
		resp, err := s.probeStable(ctx, s.helloFor(v, remaining))
		if !accepted(resp, err, v) {
			break
		}
		idx := indexOf(remaining, resp.cipher)
		if idx < 0 {
			break // server chose a suite we did not offer
		}
		remaining = append(remaining[:idx], remaining[idx+1:]...)
		cs := tlsreg.DescribeSuite(resp.cipher, pname)
		cs.KexDetail = kexDetail(resp)
		out = append(out, cs)
		ids = append(ids, resp.cipher)
		if len(out) > 200 {
			break
		}
	}
	if len(ids) < 2 {
		return out, nil
	}
	// Server preference: offer the accepted list forwards and reversed.
	fwd, err1 := s.probe(ctx, s.helloFor(v, ids))
	rev := append([]uint16(nil), ids...)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	bwd, err2 := s.probe(ctx, s.helloFor(v, rev))
	if !accepted(fwd, err1, v) || !accepted(bwd, err2, v) {
		return out, nil
	}
	order := fwd.cipher == bwd.cipher
	if order {
		// Present suites in the server's preference order: the enumeration
		// loop already discovered them in that order.
		return out, &order
	}
	return out, &order
}

func indexOf(list []uint16, v uint16) int {
	for i, x := range list {
		if x == v {
			return i
		}
	}
	return -1
}

// enumerateGroups discovers supported key-exchange groups. With TLS 1.3 an
// empty key_share makes the server name its choice in a HelloRetryRequest;
// with TLS 1.2 the curve appears in the ServerKeyExchange of ECDHE suites.
// Each round removes the selected group from the offer, so the result is in
// server preference order.
func (s *Scanner) enumerateGroups(ctx context.Context, supported map[uint16]*serverResponse) []model.Group {
	var out []model.Group
	seen := map[uint16]bool{}
	if _, ok := supported[tlsreg.VersionTLS13]; ok {
		remaining := tlsreg.ProbeGroups()
		for len(remaining) > 0 && ctx.Err() == nil {
			cfg := s.helloFor(tlsreg.VersionTLS13, tlsreg.TLS13Suites())
			cfg.keyShareX25519 = false
			cfg.groups = remaining
			resp, err := s.probeStable(ctx, cfg)
			if err != nil || resp.alert || !resp.hasGroup || resp.version != tlsreg.VersionTLS13 {
				break
			}
			idx := indexOf(remaining, resp.group)
			if idx < 0 {
				break
			}
			remaining = append(remaining[:idx], remaining[idx+1:]...)
			seen[resp.group] = true
			out = append(out, tlsreg.DescribeGroup(resp.group, "TLS 1.3"))
		}
	}
	// TLS 1.2 ECDHE curves (also catches curves only offered pre-1.3).
	var v12 uint16
	for _, v := range []uint16{tlsreg.VersionTLS12, tlsreg.VersionTLS11, tlsreg.VersionTLS10} {
		if _, ok := supported[v]; ok {
			v12 = v
			break
		}
	}
	if v12 != 0 && !s.opts.Quick {
		var ecdhe []uint16
		for _, id := range tlsreg.LegacySuites() {
			if strings.Contains(tlsreg.SuiteName(id), "_ECDHE_") {
				ecdhe = append(ecdhe, id)
			}
		}
		var remaining []uint16
		for _, g := range tlsreg.ProbeGroups() {
			if g < 256 && g != 0 && tlsreg.DescribeGroup(g, "").Quantum == model.QuantumVulnerable {
				remaining = append(remaining, g)
			}
		}
		for len(remaining) > 0 && ctx.Err() == nil {
			cfg := s.helloFor(v12, ecdhe)
			cfg.groups = remaining
			resp, err := s.probeStable(ctx, cfg)
			if !accepted(resp, err, v12) || !resp.hasGroup {
				break
			}
			idx := indexOf(remaining, resp.group)
			if idx < 0 {
				break
			}
			remaining = append(remaining[:idx], remaining[idx+1:]...)
			if !seen[resp.group] {
				seen[resp.group] = true
				out = append(out, tlsreg.DescribeGroup(resp.group, tlsreg.VersionName(v12)))
			}
		}
	}
	return out
}

// enumerateSigSchemes lists the TLS 1.2 ServerKeyExchange signature schemes.
func (s *Scanner) enumerateSigSchemes(ctx context.Context) []string {
	var pfs []uint16
	for _, id := range tlsreg.LegacySuites() {
		n := tlsreg.SuiteName(id)
		if strings.Contains(n, "_ECDHE_") || strings.Contains(n, "_DHE_") {
			pfs = append(pfs, id)
		}
	}
	// Offer strong schemes first and SHA-1 last, so a SHA-1 choice reflects
	// the server's own preference rather than our offer order.
	remaining := sigAlgsStrongFirst()
	var out []string
	for i := 0; i < 24 && len(remaining) > 0 && ctx.Err() == nil; i++ {
		cfg := s.helloFor(tlsreg.VersionTLS12, pfs)
		cfg.sigAlgs = remaining
		resp, err := s.probeStable(ctx, cfg)
		if !accepted(resp, err, tlsreg.VersionTLS12) || !resp.hasSkeSig {
			break
		}
		idx := indexOf(remaining, resp.skeSigAlg)
		if idx < 0 {
			break
		}
		remaining = append(remaining[:idx], remaining[idx+1:]...)
		out = append(out, tlsreg.SigSchemeName(resp.skeSigAlg))
	}
	return out
}

func boolp(b bool) *bool { return &b }

// features fills in renegotiation, compression, tickets, EMS, heartbeat,
// ALPN and TLS_FALLBACK_SCSV behaviour.
func (s *Scanner) features(ctx context.Context, res *model.TLSResult, supported map[uint16]*serverResponse) {
	var best uint16
	for _, v := range []uint16{tlsreg.VersionTLS12, tlsreg.VersionTLS11, tlsreg.VersionTLS10, tlsreg.VersionSSL3} {
		if _, ok := supported[v]; ok {
			best = v
			break
		}
	}
	// ALPN (encrypted in TLS 1.3, so use a real handshake per protocol).
	protos := []string{"h2", "http/1.1"}
	if len(s.opts.ALPN) > 0 {
		protos = s.opts.ALPN
	}
	for _, proto := range protos {
		if st, err := s.goTLSHandshake(ctx, []string{proto}); err == nil && st.NegotiatedProtocol == proto {
			res.ALPN = append(res.ALPN, proto)
		}
	}
	if best == 0 {
		return
	}
	r := supported[best]
	if best != tlsreg.VersionSSL3 {
		res.SecureReneg = boolp(r.hasExt(extRenegotiationInfo))
	}
	res.SessionTicket = boolp(r.hasExt(extSessionTicket))
	res.ExtMasterSec = boolp(r.hasExt(extExtendedMasterSec))
	res.Heartbeat = boolp(r.hasExt(extHeartbeat))

	cfg := s.helloFor(best, tlsreg.LegacySuites())
	cfg.compression = true
	if resp, err := s.probe(ctx, cfg); accepted(resp, err, best) {
		res.Compression = boolp(resp.compression != 0)
	}

	// TLS_FALLBACK_SCSV: offer a lower supported version flagged as a
	// fallback; a compliant server answers inappropriate_fallback.
	var lower uint16
	for _, v := range []uint16{tlsreg.VersionTLS11, tlsreg.VersionTLS10, tlsreg.VersionSSL3} {
		if _, ok := supported[v]; ok && v < best {
			lower = v
			break
		}
	}
	if lower == 0 {
		if _, ok := supported[tlsreg.VersionTLS13]; ok {
			lower = best
		}
	}
	if lower != 0 {
		cfg := s.helloFor(lower, tlsreg.LegacySuites())
		cfg.fallbackSCSV = true
		resp, err := s.probe(ctx, cfg)
		switch {
		case err == nil && resp.alert && resp.alertDesc == alertInappropriateFallbk:
			res.FallbackSCSV = boolp(true)
		case accepted(resp, err, lower):
			res.FallbackSCSV = boolp(false)
		}
	}
}

// collectCertificates retrieves the served chain(s) with crypto/tls (works
// for TLS 1.3) and with raw TLS ≤1.2 hellos restricted by authentication
// algorithm (finds additional RSA/ECDSA/DSA certificates on dual-cert
// servers), then verifies each chain.
func (s *Scanner) collectCertificates(ctx context.Context, res *model.TLSResult, supported map[uint16]*serverResponse, ssl2Cert []byte) {
	type chain struct {
		certs [][]byte
		via   string
	}
	var chains []chain
	seenLeaf := map[string]bool{}
	addChain := func(certs [][]byte, via string) {
		if len(certs) == 0 {
			return
		}
		k := string(certs[0])
		if seenLeaf[k] {
			return
		}
		seenLeaf[k] = true
		chains = append(chains, chain{certs, via})
	}

	if raw, ocsp, err := s.goTLSChain(ctx); err == nil {
		addChain(raw, "handshake")
		res.OCSPStapled = len(ocsp) > 0
	} else {
		s.logf("crypto/tls handshake failed: %v", err)
	}
	var legacy uint16
	for _, v := range []uint16{tlsreg.VersionTLS12, tlsreg.VersionTLS11, tlsreg.VersionTLS10, tlsreg.VersionSSL3} {
		if _, ok := supported[v]; ok {
			legacy = v
			break
		}
	}
	if legacy != 0 {
		if r := supported[legacy]; len(r.certs) > 0 {
			addChain(r.certs, "legacy handshake")
		}
		for _, auth := range []string{"_ECDSA_", "_RSA_", "_DSS_"} {
			var ids []uint16
			for _, id := range tlsreg.LegacySuites() {
				n := tlsreg.SuiteName(id)
				if strings.Contains(n, auth) || (auth == "_RSA_" && strings.HasPrefix(n, "TLS_RSA_WITH")) {
					if !strings.Contains(n, "_PSK_") {
						ids = append(ids, id)
					}
				}
			}
			resp, err := s.probe(ctx, s.helloFor(legacy, ids))
			if accepted(resp, err, legacy) && len(resp.certs) > 0 {
				addChain(resp.certs, strings.Trim(auth, "_")+" suites")
			}
		}
	}
	if len(ssl2Cert) > 0 {
		addChain([][]byte{ssl2Cert}, "SSLv2")
	}
	if len(chains) == 0 {
		res.ChainError = "no certificate could be retrieved"
		return
	}
	var raw [][][]byte
	var via []string
	for _, ch := range chains {
		raw, via = append(raw, ch.certs), append(via, ch.via)
	}
	s.analyzeChains(ctx, res, raw, via)
}

// AnalyzeChain analyses a certificate chain obtained by other means (for
// example a QUIC handshake) exactly like a served TLS chain: certificate
// details, trust, hostname, missing and problematic intermediates.
func (s *Scanner) AnalyzeChain(ctx context.Context, res *model.TLSResult, certs [][]byte, via string) {
	if len(certs) == 0 {
		res.ChainError = "no certificate could be retrieved"
		return
	}
	s.analyzeChains(ctx, res, [][][]byte{certs}, []string{via})
}

func (s *Scanner) analyzeChains(ctx context.Context, res *model.TLSResult, rawChains [][][]byte, vias []string) {
	type chain struct {
		certs [][]byte
		via   string
	}
	var chains []chain
	for i := range rawChains {
		chains = append(chains, chain{rawChains[i], vias[i]})
	}
	roots := s.opts.Roots
	if roots == nil {
		roots, _ = x509.SystemCertPool()
	}
	hostname := s.opts.SNI
	for ci, ch := range chains {
		var parsed []*x509.Certificate
		var infos []model.CertInfo
		for i, der := range ch.certs {
			opts := certinfo.Options{Now: s.now(), IncludePEM: true, ServedLeaf: i == 0,
				ExpiryWarnDays: s.opts.ExpiryWarnDays, ExpiryCritDays: s.opts.ExpiryCritDays}
			if i == 0 && ci == 0 {
				opts.Hostname = hostname
			}
			info, err := certinfo.AnalyzeRawCertificate(der, opts)
			if err != nil {
				info = model.CertInfo{Kind: "x509-certificate", Findings: []model.Finding{{Severity: model.SevMedium, Category: "certificate", Title: "Unparseable certificate", Detail: err.Error()}}}
			}
			info.ChainIndex = i
			info.Source = fmt.Sprintf("chain %d (%s) #%d", ci+1, ch.via, i)
			infos = append(infos, info)
			if c, err := x509.ParseCertificate(der); err == nil {
				parsed = append(parsed, c)
			}
		}
		// Verify and analyse the chain (missing / problematic intermediates).
		if len(parsed) > 0 && len(parsed) == len(ch.certs) {
			// Strict verification exactly as served (EKU any, as before).
			inter := x509.NewCertPool()
			for _, c := range parsed[1:] {
				inter.AddCert(c)
			}
			_, verr := parsed[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: s.now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
			an := chaincheck.Analyze(ctx, parsed, chaincheck.Options{Roots: roots, Now: s.now(), FetchAIA: s.opts.FetchAIA, ForTLS: true})
			trusted := verr == nil || an.Trusted
			infos[0].Trusted = &trusted
			infos[0].Findings = append(infos[0].Findings, an.Findings...)
			model.SortFindings(infos[0].Findings)
			if ci == 0 {
				res.ChainTrusted = &trusted
				switch {
				case verr == nil:
				case an.Trusted:
					res.ChainError = "trusted only after fetching the missing intermediate certificate(s) via AIA"
				default:
					res.ChainError = verr.Error()
				}
				if hostname != "" {
					m := parsed[0].VerifyHostname(hostname) == nil
					res.HostnameMatch = &m
				}
				var issuer *x509.Certificate
				if len(parsed) > 1 {
					issuer = parsed[1]
				} else if len(an.Fetched) > 0 {
					issuer = an.Fetched[0]
				}
				s.pkiChecks(ctx, res, parsed[0], issuer)
			}
			for i, f := range an.Fetched {
				mi := certinfo.AnalyzeCertificate(f, certinfo.Options{Now: s.now(), IncludePEM: true,
					ExpiryWarnDays: s.opts.ExpiryWarnDays, ExpiryCritDays: s.opts.ExpiryCritDays})
				mi.ChainIndex = -1
				mi.Source = "missing from chain " + strconv.Itoa(ci+1) + "; fetched from " + an.FetchedFrom[i]
				res.MissingIntermediates = append(res.MissingIntermediates, mi)
			}
		}
		res.Chains = append(res.Chains, infos)
	}
}

// goTLSChain completes a handshake with crypto/tls (verification disabled
// so the raw chain is always returned) and returns the peer chain and any
// stapled OCSP response.
func (s *Scanner) goTLSChain(ctx context.Context) ([][]byte, []byte, error) {
	st, err := s.goTLSHandshake(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	var out [][]byte
	for _, cert := range st.PeerCertificates {
		out = append(out, cert.Raw)
	}
	s.tlsSCTs = st.SignedCertificateTimestamps
	return out, st.OCSPResponse, nil
}

func (s *Scanner) goTLSHandshake(ctx context.Context, alpn []string) (tls.ConnectionState, error) {
	c, err := s.dial(ctx)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer c.Close()
	var suites []uint16
	for _, cs := range tls.CipherSuites() {
		suites = append(suites, cs.ID)
	}
	for _, cs := range tls.InsecureCipherSuites() {
		suites = append(suites, cs.ID)
	}
	cfg := &tls.Config{
		ServerName:         s.opts.SNI,
		InsecureSkipVerify: true, // we verify ourselves to report details
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suites,
		NextProtos:         alpn,
	}
	if len(alpn) == 0 {
		cfg.NextProtos = s.opts.ALPN
	}
	tc := tls.Client(c, cfg)
	tc.SetDeadline(time.Now().Add(s.opts.Timeout))
	if err := tc.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return tc.ConnectionState(), nil
}

// SortSuites orders suites by protocol (newest first) keeping discovery
// order within a protocol.
func SortSuites(cs []model.CipherSuite) {
	rank := map[string]int{"TLS 1.3": 0, "TLS 1.2": 1, "TLS 1.1": 2, "TLS 1.0": 3, "SSLv3": 4, "SSLv2": 5}
	sort.SliceStable(cs, func(i, j int) bool { return rank[cs[i].Protocol] < rank[cs[j].Protocol] })
}

// pkiChecks runs the live OCSP / CRL checks and the CT summary for the leaf.
func (s *Scanner) pkiChecks(ctx context.Context, res *model.TLSResult, leaf, issuer *x509.Certificate) {
	if leaf.IsCA && leaf.CheckSignatureFrom(leaf) == nil {
		return // self-signed: nothing to revoke or log
	}
	client := &http.Client{Timeout: s.opts.Timeout}
	if s.opts.OCSP || s.opts.CRL {
		rv := &model.RevocationResult{MustStaple: pkicheck.HasMustStaple(leaf), Stapled: res.OCSPStapled, IssuerKnown: issuer != nil}
		if issuer != nil && s.opts.OCSP && len(leaf.OCSPServer) > 0 {
			s.logf("OCSP query %s", leaf.OCSPServer[0])
			rv.OCSP = pkicheck.QueryOCSP(ctx, client, leaf, issuer, s.now())
		}
		if issuer != nil && s.opts.CRL && len(leaf.CRLDistributionPoints) > 0 {
			s.logf("CRL download %s", leaf.CRLDistributionPoints[0])
			rv.CRL = pkicheck.CheckCRL(ctx, client, leaf, issuer, s.now())
		}
		res.Revocation = rv
	}
	if s.opts.CT {
		res.CT = pkicheck.CT(leaf, s.tlsSCTs)
		if s.opts.CrtshDays > 0 {
			if d := registeredDomain(leaf, s.opts.SNI); d != "" {
				s.logf("crt.sh search for %s", d)
				res.CT.Search = pkicheck.SearchCrtsh(ctx, &http.Client{Timeout: 30 * time.Second}, d, s.opts.CrtshDays, s.now())
			}
		}
	}
}

// registeredDomain guesses the domain to search in CT: the SNI (or first
// DNS name) without its first label when it has three or more labels.
func registeredDomain(leaf *x509.Certificate, sni string) string {
	name := sni
	if name == "" && len(leaf.DNSNames) > 0 {
		name = leaf.DNSNames[0]
	}
	name = strings.TrimPrefix(strings.ToLower(name), "*.")
	if net.ParseIP(name) != nil || !strings.Contains(name, ".") {
		return ""
	}
	if parts := strings.Split(name, "."); len(parts) > 2 {
		name = strings.Join(parts[len(parts)-2:], ".")
		if len(parts[len(parts)-2]) <= 3 && len(parts) > 3 { // e.g. example.co.uk
			name = strings.Join(parts[len(parts)-3:], ".")
		}
	}
	return name
}
