package dnsscan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// lookup queries name/type through the resolver with DNSSEC OK (and CD
// clear, so a validating resolver sets AD).
func lookup(ctx context.Context, name string, t uint16, o Options) (*Msg, error) {
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Resolver == "" {
		o.Resolver = SystemResolver()
	}
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return Exchange(ctx, Query{Name: name, Type: t, Class: ClassIN, RD: true, DO: true, Server: o.Resolver, Timeout: o.Timeout, Dial: o.Dial})
}

func rrsOf(m *Msg, t uint16) []RR {
	var out []RR
	for _, rr := range m.Answer {
		if rr.Type == t {
			out = append(out, rr)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// CAA (RFC 8659)

// LookupCAA finds the relevant CAA record set for host by climbing from the
// name towards the root (RFC 8659 §3), stopping at the first non-empty set.
func LookupCAA(ctx context.Context, host string, o Options) (*model.CAAResult, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	res := &model.CAAResult{Name: host}
	labels := strings.Split(host, ".")
	for i := 0; i < len(labels)-1; i++ {
		name := strings.Join(labels[i:], ".")
		m, err := lookup(ctx, name, TypeCAA, o)
		if err != nil {
			return nil, err
		}
		if m.Rcode != 0 && m.Rcode != 3 { // NOERROR / NXDOMAIN are fine
			return nil, fmt.Errorf("CAA lookup for %s: rcode %d", name, m.Rcode)
		}
		rrs := rrsOf(m, TypeCAA)
		if len(rrs) == 0 {
			continue
		}
		res.Found, res.FoundAt, res.DNSSEC = true, name, m.AD
		for _, rr := range rrs {
			if rec, ok := parseCAA(rr.Data); ok {
				res.Records = append(res.Records, rec)
			}
		}
		return res, nil
	}
	return res, nil
}

func parseCAA(d []byte) (model.CAARecord, bool) {
	if len(d) < 2 || len(d) < 2+int(d[1]) {
		return model.CAARecord{}, false
	}
	tl := int(d[1])
	return model.CAARecord{Critical: d[0]&0x80 != 0, Tag: strings.ToLower(string(d[2 : 2+tl])), Value: string(d[2+tl:])}, true
}

// caDomains maps CA names (as found in issuer organisations) to the CAA
// issuer domains they publish (Mozilla/CCADB "CAA identifiers").
var caDomains = []struct {
	match   []string
	domains []string
}{
	{[]string{"let's encrypt", "isrg"}, []string{"letsencrypt.org"}},
	{[]string{"google trust services"}, []string{"pki.goog"}},
	{[]string{"digicert", "geotrust", "rapidssl", "thawte", "symantec", "verisign"}, []string{"digicert.com", "geotrust.com", "rapidssl.com", "thawte.com", "symantec.com", "digicert.ne.jp", "cybertrust.ne.jp", "amazontrust.com"}},
	{[]string{"sectigo", "comodo", "usertrust", "zerossl"}, []string{"sectigo.com", "comodoca.com", "comodo.com", "usertrust.com", "trust-provider.com", "zerossl.com"}},
	{[]string{"globalsign"}, []string{"globalsign.com"}},
	{[]string{"amazon"}, []string{"amazon.com", "amazontrust.com", "awstrust.com", "amazonaws.com"}},
	{[]string{"godaddy", "starfield"}, []string{"godaddy.com", "starfieldtech.com"}},
	{[]string{"entrust", "affirmtrust"}, []string{"entrust.net", "affirmtrust.com"}},
	{[]string{"buypass"}, []string{"buypass.com", "buypass.no"}},
	{[]string{"microsoft"}, []string{"microsoft.com"}},
	{[]string{"ssl corporation", "ssl.com"}, []string{"ssl.com"}},
	{[]string{"certum", "asseco", "unizeto"}, []string{"certum.pl", "certum.eu"}},
	{[]string{"harica", "hellenic academic"}, []string{"harica.gr"}},
	{[]string{"actalis"}, []string{"actalis.it"}},
	{[]string{"identrust"}, []string{"identrust.com"}},
	{[]string{"telia"}, []string{"telia.com", "telia.fi", "telia.se"}},
	{[]string{"swisssign"}, []string{"swisssign.com"}},
	{[]string{"quovadis"}, []string{"quovadisglobal.com", "digicert.com"}},
}

// CADomains returns the CAA issuer domains for the CA that issued a chain
// (looking at the organisations of the issuers in the chain).
func CADomains(chain []*x509.Certificate) []string {
	var names []string
	for _, c := range chain {
		names = append(names, c.Issuer.Organization...)
		names = append(names, c.Issuer.CommonName)
	}
	for _, n := range names {
		ln := strings.ToLower(n)
		for _, ca := range caDomains {
			for _, m := range ca.match {
				if strings.Contains(ln, m) {
					return ca.domains
				}
			}
		}
	}
	return nil
}

// CAAAuthorizes reports whether the CAA set allows one of domains to issue
// (wildcard selects issuewild when present, RFC 8659 §4.3).
func CAAAuthorizes(r *model.CAAResult, domains []string, wildcard bool) bool {
	if !r.Found {
		return true
	}
	tag := "issue"
	if wildcard {
		for _, rec := range r.Records {
			if rec.Tag == "issuewild" {
				tag = "issuewild"
				break
			}
		}
	}
	for _, rec := range r.Records {
		if rec.Tag != tag {
			continue
		}
		d := strings.ToLower(strings.TrimSpace(strings.SplitN(rec.Value, ";", 2)[0]))
		for _, x := range domains {
			if d == x {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// DANE / TLSA (RFC 6698, 7671, 7672)

// LookupTLSA queries _port._proto.host TLSA.
func LookupTLSA(ctx context.Context, host string, port int, o Options) (*model.DANEResult, error) {
	name := fmt.Sprintf("_%d._tcp.%s", port, strings.TrimSuffix(strings.ToLower(host), "."))
	m, err := lookup(ctx, name, TypeTLSA, o)
	if err != nil {
		return nil, err
	}
	res := &model.DANEResult{Name: name, DNSSEC: m.AD}
	for _, rr := range rrsOf(m, TypeTLSA) {
		if len(rr.Data) < 4 {
			continue
		}
		res.Records = append(res.Records, model.TLSARecord{Usage: int(rr.Data[0]), Selector: int(rr.Data[1]),
			MatchingType: int(rr.Data[2]), Data: hex.EncodeToString(rr.Data[3:])})
	}
	return res, nil
}

// UsageName names a TLSA certificate usage.
func UsageName(u int) string {
	switch u {
	case 0:
		return "PKIX-TA"
	case 1:
		return "PKIX-EE"
	case 2:
		return "DANE-TA"
	case 3:
		return "DANE-EE"
	}
	return fmt.Sprintf("usage %d", u)
}

func tlsaData(c *x509.Certificate, selector, mtype int) []byte {
	var d []byte
	switch selector {
	case 0:
		d = c.Raw
	case 1:
		d = c.RawSubjectPublicKeyInfo
	default:
		return nil
	}
	switch mtype {
	case 0:
		return d
	case 1:
		h := sha256.Sum256(d)
		return h[:]
	case 2:
		h := sha512.Sum512(d)
		return h[:]
	}
	return nil
}

// MatchTLSA marks each record that matches the served chain: end-entity
// usages (1, 3) against the leaf, trust-anchor usages (0, 2) against any
// issuer certificate in the chain. PKIX path validation for usages 0/1 is
// the TLS scan's trust check.
func MatchTLSA(r *model.DANEResult, chain []*x509.Certificate) {
	r.Matched = false
	for i := range r.Records {
		rec := &r.Records[i]
		want, err := hex.DecodeString(rec.Data)
		if err != nil || len(chain) == 0 {
			continue
		}
		cands := chain[:1]
		if rec.Usage == 0 || rec.Usage == 2 {
			cands = chain[1:]
		}
		rec.Matches = false
		for _, c := range cands {
			if got := tlsaData(c, rec.Selector, rec.MatchingType); got != nil && bytes.Equal(got, want) {
				rec.Matches = true
				r.Matched = true
				break
			}
		}
	}
}
