// Package chaincheck analyses a certificate chain as served by a server (or
// stored in a bundle): it detects missing intermediate certificates
// (optionally fetching them from the AIA caIssuers URL, as browsers do),
// and problems with the intermediates themselves — non-CA certificates,
// path-length and key-usage violations, EKUs that exclude serverAuth,
// signatures that do not verify, wrong order, duplicates, certificates that
// play no part in the path, expired cross-signs and distrusted CAs.
package chaincheck

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// Options configure the analysis.
type Options struct {
	Roots *x509.CertPool
	Now   time.Time
	// FetchAIA downloads missing issuers from the caIssuers URL.
	FetchAIA bool
	// ForTLS checks intermediates' EKUs for serverAuth.
	ForTLS bool
	// Client is used for AIA downloads (default: 10 s timeout).
	Client *http.Client
}

// Result is the outcome of the analysis.
type Result struct {
	Findings []model.Finding
	// Fetched are missing issuers downloaded via AIA, in path order.
	Fetched []*x509.Certificate
	// FetchedFrom are the URLs they came from.
	FetchedFrom []string
	// Path is the validated path (leaf first), when one was found.
	Path []*x509.Certificate
	// Trusted reports whether the leaf validates with the served chain
	// (plus fetched intermediates).
	Trusted bool
	// TrustedAsServed reports whether it validates without AIA help.
	TrustedAsServed bool
	// Missing is true when at least one intermediate was not served.
	Missing bool
}

func (o Options) now() time.Time {
	if o.Now.IsZero() {
		return time.Now()
	}
	return o.Now
}

func add(r *Result, sev model.Severity, cat, title, detail string) {
	r.Findings = append(r.Findings, model.Finding{Severity: sev, Category: cat, Title: title, Detail: detail})
}

func name(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName
	}
	return c.Subject.String()
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func issues(parent, child *x509.Certificate) bool {
	return bytes.Equal(parent.RawSubject, child.RawIssuer) &&
		child.CheckSignature(parent.SignatureAlgorithm, child.RawTBSCertificate, child.Signature) == nil ||
		bytes.Equal(parent.RawSubject, child.RawIssuer) && child.CheckSignatureFrom(parent) == nil
}

// verify validates leaf with the given intermediates.
func verify(leaf *x509.Certificate, inter []*x509.Certificate, o Options) ([][]*x509.Certificate, error) {
	pool := x509.NewCertPool()
	for _, c := range inter {
		pool.AddCert(c)
	}
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	if o.ForTLS {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	return leaf.Verify(x509.VerifyOptions{Roots: o.Roots, Intermediates: pool, CurrentTime: o.now(), KeyUsages: eku})
}

// Analyze checks served (leaf first).
func Analyze(ctx context.Context, served []*x509.Certificate, o Options) Result {
	var r Result
	if len(served) == 0 {
		return r
	}
	if o.Roots == nil {
		o.Roots, _ = x509.SystemCertPool()
		if o.Roots == nil {
			o.Roots = x509.NewCertPool()
		}
	}
	leaf := served[0]

	// Duplicates.
	seen := map[string]bool{}
	var uniq []*x509.Certificate
	for _, c := range served {
		if seen[string(c.Raw)] {
			add(&r, model.SevLow, "chain", "Duplicate certificate in chain", name(c)+" is sent more than once.")
			continue
		}
		seen[string(c.Raw)] = true
		uniq = append(uniq, c)
	}

	chains, err := verify(leaf, uniq[1:], o)
	r.TrustedAsServed = err == nil
	inter := append([]*x509.Certificate(nil), uniq[1:]...)

	// Missing issuers: walk the name path, fetching from AIA if allowed.
	if !r.TrustedAsServed && !selfSigned(leaf) {
		cur := lastInPath(leaf, uniq)
		for i := 0; i < 4 && !selfSigned(cur); i++ {
			if issuedByRoot(cur, o) {
				break
			}
			if hasIssuer(cur, inter) {
				break
			}
			r.Missing = true
			if !o.FetchAIA || len(cur.IssuingCertificateURL) == 0 {
				detail := fmt.Sprintf("The issuer of %s (%s) is not sent by the server.", name(cur), cur.Issuer.String())
				if len(cur.IssuingCertificateURL) > 0 {
					detail += " It is available at " + cur.IssuingCertificateURL[0] + "."
				} else {
					detail += " The certificate has no AIA caIssuers URL, so clients cannot fetch it."
				}
				add(&r, model.SevMedium, "chain", "Missing intermediate certificate", detail+" Browsers may still build the chain; many other clients (Java, Go, curl, Android apps) will fail.")
				break
			}
			fetched, url := fetchIssuer(ctx, cur, o)
			if fetched == nil {
				add(&r, model.SevMedium, "chain", "Missing intermediate certificate",
					fmt.Sprintf("The issuer of %s (%s) is not sent, and downloading it from %s failed.", name(cur), cur.Issuer.String(), strings.Join(cur.IssuingCertificateURL, ", ")))
				break
			}
			r.Fetched = append(r.Fetched, fetched)
			r.FetchedFrom = append(r.FetchedFrom, url)
			inter = append(inter, fetched)
			add(&r, model.SevMedium, "chain", "Missing intermediate certificate",
				fmt.Sprintf("The server does not send %s (issuer of %s); it was fetched from %s. Serve the full chain: clients that do not chase AIA URLs (Java, Go, curl, Android apps, Firefox without its preload) will fail.", name(fetched), name(cur), url))
			cur = fetched
		}
		if len(r.Fetched) > 0 {
			chains, err = verify(leaf, inter, o)
		}
	}
	r.Trusted = err == nil
	if r.Trusted && len(chains) > 0 {
		r.Path = shortest(chains)
	}

	// Certificates that are served but play no part in the path.
	if r.Path != nil {
		inPath := map[string]bool{}
		for _, c := range r.Path {
			inPath[string(c.Raw)] = true
		}
		for _, c := range uniq[1:] {
			if inPath[string(c.Raw)] {
				if selfSigned(c) {
					add(&r, model.SevInfo, "chain", "Root certificate included in served chain", name(c)+" is the trust anchor; clients already have it, so sending it only wastes bytes.")
				}
				continue
			}
			switch {
			case o.now().After(c.NotAfter):
				add(&r, model.SevMedium, "chain", "Expired certificate in chain",
					fmt.Sprintf("%s expired on %s and is not needed for the path; some clients still try it and fail. Remove it (often an expired cross-sign).", name(c), c.NotAfter.Format("2006-01-02")))
			case selfSigned(c) && bytes.Equal(c.RawSubject, r.Path[len(r.Path)-1].RawSubject):
				add(&r, model.SevInfo, "chain", "Root certificate included in served chain", name(c)+" is a self-signed root; clients ignore it, so sending it only wastes bytes.")
			default:
				add(&r, model.SevLow, "chain", "Extraneous certificate in chain", name(c)+" is not part of the certification path to a trusted root.")
			}
		}
	}

	// Order: each served certificate should be followed by its issuer.
	for i := 0; i+1 < len(uniq); i++ {
		if !bytes.Equal(uniq[i].RawIssuer, uniq[i+1].RawSubject) && !selfSigned(uniq[i]) {
			if hasIssuer(uniq[i], uniq[i+1:]) {
				add(&r, model.SevLow, "chain", "Chain order incorrect", fmt.Sprintf("Certificate #%d (%s) is not followed by its issuer.", i, name(uniq[i])))
				break
			}
		}
	}

	// Intermediate problems along the path (served or fetched).
	path := r.Path
	if path == nil {
		path = namePath(leaf, inter)
	}
	for i := 1; i < len(path); i++ {
		c := path[i]
		if selfSigned(c) {
			continue // the trust anchor
		}
		role := "Intermediate " + name(c)
		if !c.BasicConstraintsValid || !c.IsCA {
			add(&r, model.SevHigh, "chain", "Intermediate is not a CA certificate", role+" lacks basicConstraints CA:TRUE, so it must not issue certificates; strict clients reject the chain.")
		}
		if c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageCertSign == 0 {
			add(&r, model.SevHigh, "chain", "Intermediate without keyCertSign", role+" has a keyUsage extension that does not allow certificate signing.")
		}
		below := i - 1 // CA certificates between this one and the leaf
		if c.BasicConstraintsValid && (c.MaxPathLen > 0 || c.MaxPathLenZero) && below > c.MaxPathLen {
			add(&r, model.SevHigh, "chain", "Path length constraint violated", fmt.Sprintf("%s allows %d intermediate(s) below it but the path has %d.", role, c.MaxPathLen, below))
		}
		if o.ForTLS && len(c.ExtKeyUsage) > 0 && !hasEKU(c, x509.ExtKeyUsageServerAuth) && !hasEKU(c, x509.ExtKeyUsageAny) {
			add(&r, model.SevHigh, "chain", "Intermediate EKU excludes serverAuth", role+" restricts extended key usage without serverAuth; TLS clients reject certificates under it.")
		}
		if o.now().After(c.NotAfter) {
			add(&r, model.SevCritical, "chain", "Expired intermediate certificate", fmt.Sprintf("%s expired on %s.", role, c.NotAfter.Format("2006-01-02")))
		} else if o.now().Before(c.NotBefore) {
			add(&r, model.SevHigh, "chain", "Intermediate certificate not yet valid", role+" is valid from "+c.NotBefore.Format(time.RFC3339)+".")
		} else if c.NotAfter.Before(leaf.NotAfter) {
			add(&r, model.SevLow, "chain", "Intermediate expires before the leaf", fmt.Sprintf("%s expires on %s, before the leaf (%s); renew or re-chain before then.", role, c.NotAfter.Format("2006-01-02"), leaf.NotAfter.Format("2006-01-02")))
		}
	}
	// Signatures between adjacent served certificates with matching names.
	for i := 0; i+1 < len(uniq); i++ {
		child, parent := uniq[i], uniq[i+1]
		if bytes.Equal(child.RawIssuer, parent.RawSubject) && child.CheckSignatureFrom(parent) != nil &&
			child.CheckSignature(parent.SignatureAlgorithm, child.RawTBSCertificate, child.Signature) != nil {
			if parent.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm { // PQ keys cannot be checked here
				add(&r, model.SevHigh, "chain", "Signature does not verify against the next certificate",
					fmt.Sprintf("%s names %s as issuer but its signature does not verify with that certificate's key (wrong intermediate, e.g. a re-keyed CA).", name(child), name(parent)))
			}
		}
	}

	// Distrusted CAs anywhere in the served or fetched chain.
	for _, c := range append(append([]*x509.Certificate{}, uniq...), r.Fetched...) {
		if why := distrusted(c, leaf); why != "" {
			add(&r, model.SevHigh, "trust", "Distrusted CA in chain", why)
			break
		}
	}
	return r
}

func hasEKU(c *x509.Certificate, u x509.ExtKeyUsage) bool {
	for _, e := range c.ExtKeyUsage {
		if e == u {
			return true
		}
	}
	return false
}

func hasIssuer(c *x509.Certificate, pool []*x509.Certificate) bool {
	for _, p := range pool {
		if p != c && bytes.Equal(p.RawSubject, c.RawIssuer) {
			return true
		}
	}
	return false
}

// issuedByRoot reports whether a trust anchor signs c.
func issuedByRoot(c *x509.Certificate, o Options) bool {
	_, err := c.Verify(x509.VerifyOptions{Roots: o.Roots, CurrentTime: o.now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err == nil
}

// lastInPath follows issuers by name from leaf through pool.
func lastInPath(leaf *x509.Certificate, pool []*x509.Certificate) *x509.Certificate {
	p := namePath(leaf, pool)
	return p[len(p)-1]
}

func namePath(leaf *x509.Certificate, pool []*x509.Certificate) []*x509.Certificate {
	path := []*x509.Certificate{leaf}
	used := map[*x509.Certificate]bool{leaf: true}
	cur := leaf
	for len(path) < 10 && !selfSigned(cur) {
		var next *x509.Certificate
		for _, p := range pool {
			if !used[p] && issues(p, cur) {
				next = p
				break
			}
		}
		if next == nil {
			for _, p := range pool {
				if !used[p] && bytes.Equal(p.RawSubject, cur.RawIssuer) {
					next = p
					break
				}
			}
		}
		if next == nil {
			break
		}
		used[next] = true
		path = append(path, next)
		cur = next
	}
	return path
}

func shortest(chains [][]*x509.Certificate) []*x509.Certificate {
	best := chains[0]
	for _, c := range chains[1:] {
		if len(c) < len(best) {
			best = c
		}
	}
	return best
}

// ---------------------------------------------------------------------------
// AIA

var (
	aiaMu    sync.Mutex
	aiaCache = map[string]*x509.Certificate{}
)

func fetchIssuer(ctx context.Context, c *x509.Certificate, o Options) (*x509.Certificate, string) {
	client := o.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	for _, url := range c.IssuingCertificateURL {
		if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
			continue
		}
		aiaMu.Lock()
		cached, ok := aiaCache[url]
		aiaMu.Unlock()
		if !ok {
			cached = download(ctx, client, url, c)
			aiaMu.Lock()
			aiaCache[url] = cached
			aiaMu.Unlock()
		}
		if cached != nil {
			return cached, url
		}
	}
	return nil, ""
}

func download(ctx context.Context, client *http.Client, url string, child *x509.Certificate) *x509.Certificate {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil
	}
	for _, c := range parseAny(b) {
		if bytes.Equal(c.RawSubject, child.RawIssuer) {
			return c
		}
	}
	return nil
}

// parseAny accepts DER, PEM or a DER PKCS#7 certs-only bundle.
func parseAny(b []byte) []*x509.Certificate {
	if certs, err := x509.ParseCertificates(b); err == nil && len(certs) > 0 {
		return certs
	}
	var out []*x509.Certificate
	rest := b
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			out = append(out, c)
		}
	}
	if len(out) > 0 {
		return out
	}
	return pkcs7Certs(b)
}

func pkcs7Certs(b []byte) []*x509.Certificate {
	var ci struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}
	if _, err := asn1.Unmarshal(b, &ci); err != nil {
		return nil
	}
	var sd struct {
		Version      int
		Digests      asn1.RawValue
		ContentInfo  asn1.RawValue
		Certificates asn1.RawValue `asn1:"optional,tag:0"`
	}
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil
	}
	certs, _ := x509.ParseCertificates(sd.Certificates.Bytes)
	return certs
}

// ---------------------------------------------------------------------------
// Distrust

type distrust struct {
	match  string // substring of the subject or issuer organisation/CN
	after  time.Time
	reason string
}

var distrustList = []distrust{
	{"WoSign", time.Time{}, "WoSign was distrusted by all major browsers in 2016-2017 for misissuance and backdating."},
	{"StartCom", time.Time{}, "StartCom was distrusted by all major browsers in 2016-2017 together with WoSign."},
	{"TrustCor", time.Time{}, "TrustCor roots were removed by Mozilla, Apple, Google and Microsoft in 2022-2023."},
	{"Camerfirma", time.Time{}, "Chrome and Mozilla distrusted Camerfirma in 2021 after repeated compliance failures."},
	{"Certinomis", time.Time{}, "Mozilla distrusted Certinomis in 2019."},
	{"Entrust", time.Date(2024, 11, 12, 0, 0, 0, 0, time.UTC), "Chrome, Mozilla and Apple stopped trusting Entrust TLS certificates issued after November 2024."},
	{"AffirmTrust", time.Date(2024, 11, 12, 0, 0, 0, 0, time.UTC), "AffirmTrust (Entrust) TLS certificates issued after November 2024 are no longer trusted by Chrome and Mozilla."},
	{"Chunghwa Telecom", time.Date(2025, 8, 1, 0, 0, 0, 0, time.UTC), "Chrome stopped trusting Chunghwa Telecom TLS certificates issued after 31 July 2025."},
	{"NetLock", time.Date(2025, 8, 1, 0, 0, 0, 0, time.UTC), "Chrome stopped trusting NetLock TLS certificates issued after 31 July 2025."},
}

func distrusted(c, leaf *x509.Certificate) string {
	hay := strings.Join(append(append([]string{c.Subject.CommonName, c.Issuer.CommonName}, c.Subject.Organization...), c.Issuer.Organization...), " | ")
	for _, d := range distrustList {
		if !strings.Contains(strings.ToLower(hay), strings.ToLower(d.match)) {
			continue
		}
		if !d.after.IsZero() && leaf.NotBefore.Before(d.after) {
			continue
		}
		return name(c) + ": " + d.reason
	}
	return ""
}
