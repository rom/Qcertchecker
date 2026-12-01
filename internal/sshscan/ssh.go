// Package sshscan inspects an SSH server: its identification banner, the
// algorithms offered in its KEXINIT (key exchange including post-quantum
// hybrids, host-key, cipher, MAC, compression), the Terrapin (CVE-2023-48795)
// countermeasure, and every host key and host certificate it serves. Host
// keys are obtained by running only the first half of a key exchange: no
// authentication is ever attempted.
package sshscan

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/certinfo"
	"github.com/rom/qcertchecker/internal/model"
	"github.com/rom/qcertchecker/internal/version"
)

// Options configure an SSH scan.
type Options struct {
	Timeout time.Duration
	Now     time.Time
	Log     func(string)
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	// SkipHostKeys disables per-algorithm host key retrieval.
	SkipHostKeys bool
	// ExpiryWarnDays / ExpiryCritDays: host-certificate expiry limits.
	ExpiryWarnDays, ExpiryCritDays int
}

const (
	msgDisconnect  = 1
	msgIgnore      = 2
	msgDebug       = 4
	msgKexInit     = 20
	msgKexDHInit   = 30
	msgKexDHReply  = 31
	maxPacket      = 256 * 1024
	clientBanner   = "SSH-2.0-qcertchecker"
	maxBannerLines = 64
)

type kexInit struct {
	kex, hostKey, encC2S, encS2C, macC2S, macS2C, compC2S, compS2C, langC2S, langS2C []string
	firstFollows                                                                     bool
}

type conn struct {
	c       net.Conn
	br      *bufio.Reader
	banner  string
	pre     []string
	timeout time.Duration
}

func dial(ctx context.Context, addr string, opts Options) (*conn, error) {
	dctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	var c net.Conn
	var err error
	if opts.Dial != nil {
		c, err = opts.Dial(dctx, "tcp", addr)
	} else {
		var d net.Dialer
		c, err = d.DialContext(dctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	sc := &conn{c: c, br: bufio.NewReader(c), timeout: opts.Timeout}
	c.SetDeadline(time.Now().Add(opts.Timeout))
	v := version.Version
	if _, err := fmt.Fprintf(c, "%s_%s\r\n", clientBanner, v); err != nil {
		c.Close()
		return nil, err
	}
	for i := 0; i < maxBannerLines; i++ {
		line, err := sc.br.ReadString('\n')
		if err != nil {
			c.Close()
			if line != "" {
				return nil, fmt.Errorf("not an SSH server (got %q)", trunc(line, 60))
			}
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			sc.banner = line
			return sc, nil
		}
		if i == 0 && !isPrintable(line) {
			c.Close()
			return nil, errors.New("not an SSH server (binary greeting)")
		}
		sc.pre = append(sc.pre, line)
	}
	c.Close()
	return nil, errors.New("not an SSH server (no identification string)")
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func isPrintable(s string) bool {
	for _, r := range s {
		if r < 0x20 && r != '\t' {
			return false
		}
	}
	return true
}

func (sc *conn) readPacket() ([]byte, error) {
	sc.c.SetReadDeadline(time.Now().Add(sc.timeout))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(sc.br, hdr); err != nil {
		return nil, err
	}
	l := binary.BigEndian.Uint32(hdr)
	pad := int(hdr[4])
	if l < 5 || l > maxPacket || pad >= int(l) {
		return nil, fmt.Errorf("invalid SSH packet length %d", l)
	}
	rest := make([]byte, l-1)
	if _, err := io.ReadFull(sc.br, rest); err != nil {
		return nil, err
	}
	return rest[:len(rest)-pad], nil
}

// readUntil returns the first packet whose type is in want, skipping
// IGNORE/DEBUG and failing on DISCONNECT.
func (sc *conn) readUntil(want ...byte) ([]byte, error) {
	for i := 0; i < 32; i++ {
		p, err := sc.readPacket()
		if err != nil {
			return nil, err
		}
		if len(p) == 0 {
			continue
		}
		for _, w := range want {
			if p[0] == w {
				return p, nil
			}
		}
		if p[0] == msgDisconnect {
			r := &reader{b: p[1:]}
			r.u32()
			return nil, fmt.Errorf("server disconnected: %s", string(r.str()))
		}
	}
	return nil, errors.New("expected SSH message not received")
}

func (sc *conn) writePacket(payload []byte) error {
	padLen := 8 - (len(payload)+5)%8
	if padLen < 4 {
		padLen += 8
	}
	buf := make([]byte, 5+len(payload)+padLen)
	binary.BigEndian.PutUint32(buf, uint32(1+len(payload)+padLen))
	buf[4] = byte(padLen)
	copy(buf[5:], payload)
	rand.Read(buf[5+len(payload):])
	sc.c.SetWriteDeadline(time.Now().Add(sc.timeout))
	_, err := sc.c.Write(buf)
	return err
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) u32() uint32 {
	if r.err != nil || len(r.b) < 4 {
		r.err = errors.New("truncated")
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *reader) str() []byte {
	n := r.u32()
	if r.err != nil || uint32(len(r.b)) < n {
		r.err = errors.New("truncated")
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) list() []string {
	s := string(r.str())
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func parseKexInit(p []byte) (*kexInit, error) {
	if len(p) < 17 || p[0] != msgKexInit {
		return nil, errors.New("not a KEXINIT")
	}
	r := &reader{b: p[17:]}
	k := &kexInit{}
	for _, dst := range []*[]string{&k.kex, &k.hostKey, &k.encC2S, &k.encS2C, &k.macC2S, &k.macS2C, &k.compC2S, &k.compS2C, &k.langC2S, &k.langS2C} {
		*dst = r.list()
	}
	if r.err != nil {
		return nil, fmt.Errorf("KEXINIT: %w", r.err)
	}
	if len(r.b) > 0 {
		k.firstFollows = r.b[0] != 0
	}
	return k, nil
}

func putStr(b []byte, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func buildKexInit(kex, hostKey, enc, mac, comp []string) []byte {
	b := []byte{msgKexInit}
	cookie := make([]byte, 16)
	rand.Read(cookie)
	b = append(b, cookie...)
	for _, l := range [][]string{kex, hostKey, enc, enc, mac, mac, comp, comp, nil, nil} {
		b = putStr(b, []byte(strings.Join(l, ",")))
	}
	b = append(b, 0)
	return binary.BigEndian.AppendUint32(b, 0)
}

// Scan inspects the SSH service at host:port.
func Scan(ctx context.Context, host string, port int, opts Options) (*model.SSHResult, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	sc, err := dial(ctx, addr, opts)
	if err != nil {
		return nil, err
	}
	res := &model.SSHResult{Banner: sc.banner}
	parseBanner(res, sc.banner)
	if strings.HasPrefix(res.ProtoVersion, "1.") && res.ProtoVersion != "1.99" {
		sc.c.Close()
		return res, nil
	}
	p, err := sc.readUntil(msgKexInit)
	sc.c.Close()
	if err != nil {
		return res, fmt.Errorf("reading KEXINIT: %w", err)
	}
	ki, err := parseKexInit(p)
	if err != nil {
		return res, err
	}
	res.FirstKexFollows = ki.firstFollows
	for _, a := range ki.kex {
		res.KexAlgorithms = append(res.KexAlgorithms, rate(kexRatings, a, "kex"))
		if a == "kex-strict-s-v00@openssh.com" || a == "kex-strict-s" {
			res.StrictKex = true
		}
		if a == "ext-info-s" {
			res.ExtInfo = true
		}
	}
	for _, a := range ki.hostKey {
		res.HostKeyAlgs = append(res.HostKeyAlgs, rate(hostKeyRatings, a, "hostkey"))
	}
	for _, a := range union(ki.encS2C, ki.encC2S) {
		res.Ciphers = append(res.Ciphers, rate(cipherRatings, a, "cipher"))
	}
	for _, a := range union(ki.macS2C, ki.macC2S) {
		res.MACs = append(res.MACs, rate(macRatings, a, "mac"))
	}
	res.Compression = union(ki.compS2C, ki.compC2S)
	if opts.Log != nil {
		opts.Log(fmt.Sprintf("ssh: %s, %d kex / %d host-key algorithms", res.Banner, len(ki.kex), len(ki.hostKey)))
	}

	if !opts.SkipHostKeys {
		fetchHostKeys(ctx, addr, ki, res, opts)
	}
	return res, nil
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range [][]string{a, b} {
		for _, x := range l {
			if !seen[x] {
				seen[x] = true
				out = append(out, x)
			}
		}
	}
	return out
}

func parseBanner(res *model.SSHResult, b string) {
	rest := strings.TrimPrefix(b, "SSH-")
	if i := strings.IndexByte(rest, '-'); i >= 0 {
		res.ProtoVersion = rest[:i]
		rest = rest[i+1:]
	}
	if i := strings.IndexByte(rest, ' '); i >= 0 {
		res.Software, res.Comments = rest[:i], rest[i+1:]
	} else {
		res.Software = rest
	}
}

// keyGroups collapses host-key algorithms that share one underlying key
// (rsa-sha2-512, rsa-sha2-256 and ssh-rsa all use the RSA key).
func keyGroups(algs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range algs {
		k := a
		switch a {
		case "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa":
			k = "rsa"
		case "rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com", "ssh-rsa-cert-v01@openssh.com":
			k = "rsa-cert"
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, a)
		}
	}
	return out
}

var supportedKex = []string{
	"curve25519-sha256", "curve25519-sha256@libssh.org",
	"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
	"diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512",
	"diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1",
}

func chooseKex(server []string) string {
	for _, k := range supportedKex {
		for _, s := range server {
			if s == k {
				return k
			}
		}
	}
	return ""
}

func fetchHostKeys(ctx context.Context, addr string, ki *kexInit, res *model.SSHResult, opts Options) {
	kex := chooseKex(ki.kex)
	if kex == "" {
		res.HostKeyErrors = append(res.HostKeyErrors, "no key exchange in common with the scanner (server offers: "+strings.Join(ki.kex, ",")+")")
		return
	}
	seen := map[string]bool{}
	for _, alg := range keyGroups(ki.hostKey) {
		if ctx.Err() != nil {
			return
		}
		blob, err := fetchHostKey(ctx, addr, kex, alg, ki, opts)
		if err != nil {
			res.HostKeyErrors = append(res.HostKeyErrors, alg+": "+err.Error())
			continue
		}
		if seen[string(blob)] {
			continue
		}
		seen[string(blob)] = true
		ci, err := certinfo.AnalyzeSSHPublicKey(blob, certinfo.Options{Now: opts.Now, ExpiryWarnDays: opts.ExpiryWarnDays, ExpiryCritDays: opts.ExpiryCritDays})
		if err != nil {
			res.HostKeyErrors = append(res.HostKeyErrors, alg+": "+err.Error())
			continue
		}
		ci.Source = "host key (" + alg + ")"
		if ci.Kind == "ssh-certificate" && ci.SSHCertType == "user" {
			ci.Findings = append(ci.Findings, model.Finding{Severity: model.SevHigh, Category: "ssh", Title: "Host presents a *user* certificate"})
		}
		res.HostKeys = append(res.HostKeys, ci)
	}
}

func fetchHostKey(ctx context.Context, addr, kex, alg string, ki *kexInit, opts Options) ([]byte, error) {
	sc, err := dial(ctx, addr, opts)
	if err != nil {
		return nil, err
	}
	defer sc.c.Close()
	if _, err := sc.readUntil(msgKexInit); err != nil {
		return nil, err
	}
	comp := ki.compC2S
	if len(comp) == 0 {
		comp = []string{"none"}
	}
	if err := sc.writePacket(buildKexInit([]string{kex}, []string{alg}, ki.encC2S, ki.macC2S, comp)); err != nil {
		return nil, err
	}
	pub, err := ephemeral(kex)
	if err != nil {
		return nil, err
	}
	if err := sc.writePacket(pub); err != nil {
		return nil, err
	}
	p, err := sc.readUntil(msgKexDHReply)
	if err != nil {
		return nil, err
	}
	r := &reader{b: p[1:]}
	blob := r.str()
	if r.err != nil {
		return nil, errors.New("malformed KEX reply")
	}
	return append([]byte(nil), blob...), nil
}

// ephemeral builds the client's KEXDH_INIT / KEX_ECDH_INIT message.
func ephemeral(kex string) ([]byte, error) {
	msg := []byte{msgKexDHInit}
	var curve ecdh.Curve
	switch {
	case strings.HasPrefix(kex, "curve25519"):
		curve = ecdh.X25519()
	case kex == "ecdh-sha2-nistp256":
		curve = ecdh.P256()
	case kex == "ecdh-sha2-nistp384":
		curve = ecdh.P384()
	case kex == "ecdh-sha2-nistp521":
		curve = ecdh.P521()
	}
	if curve != nil {
		k, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return putStr(msg, k.PublicKey().Bytes()), nil
	}
	p := modp2048
	if strings.Contains(kex, "group1-") {
		p = modp1024
	} else if strings.Contains(kex, "group16") {
		p = modp4096()
	}
	x, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 256))
	if err != nil {
		return nil, err
	}
	e := new(big.Int).Exp(big.NewInt(2), x.Add(x, big.NewInt(2)), p)
	eb := e.Bytes()
	if len(eb) > 0 && eb[0]&0x80 != 0 {
		eb = append([]byte{0}, eb...)
	}
	return putStr(msg, eb), nil
}

func hexInt(s string) *big.Int {
	n, _ := new(big.Int).SetString(strings.ReplaceAll(s, " ", ""), 16)
	return n
}

// RFC 2409 group 2 and RFC 3526 group 14.
var modp1024 = hexInt("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF")

var modp2048 = hexInt("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF")

// modp4096 is only used to produce an in-range public value; the server
// validates 1 < e < p-1, and a value reduced modulo the 2048-bit prime
// always satisfies that for the 4096-bit group.
func modp4096() *big.Int { return modp2048 }
