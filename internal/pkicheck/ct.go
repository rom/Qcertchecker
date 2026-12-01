package pkicheck

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

var oidSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// sctLogIDs extracts the log IDs from a TLS-encoded SignedCertificateTimestampList.
func sctLogIDs(list []byte) []string {
	if len(list) < 2 {
		return nil
	}
	list = list[2:]
	var ids []string
	for len(list) >= 2 {
		l := int(list[0])<<8 | int(list[1])
		if 2+l > len(list) {
			break
		}
		sct := list[2 : 2+l]
		if len(sct) >= 33 && sct[0] == 0 { // v1: version(1) + log_id(32)
			ids = append(ids, hex.EncodeToString(sct[1:33]))
		}
		list = list[2+l:]
	}
	return ids
}

// CT summarises the SCTs a client sees for cert: embedded in the
// certificate and delivered in the TLS extension.
func CT(cert *x509.Certificate, tlsSCTs [][]byte) *model.CTResult {
	r := &model.CTResult{}
	logs := map[string]bool{}
	for _, e := range cert.Extensions {
		if e.Id.Equal(oidSCTList) {
			var octets []byte
			if _, err := asn1.Unmarshal(e.Value, &octets); err == nil {
				ids := sctLogIDs(octets)
				r.Embedded = len(ids)
				for _, id := range ids {
					logs[id] = true
				}
			}
		}
	}
	for _, s := range tlsSCTs {
		if len(s) >= 33 && s[0] == 0 {
			r.TLSExtension++
			logs[hex.EncodeToString(s[1:33])] = true
		}
	}
	for id := range logs {
		r.Logs = append(r.Logs, id)
	}
	sort.Strings(r.Logs)
	days := int(cert.NotAfter.Sub(cert.NotBefore).Hours() / 24)
	r.LifetimeDays = days
	// Chrome and Apple CT policies: 2 SCTs for certificates valid ≤180
	// days, 3 beyond (embedded SCTs; TLS/OCSP-delivered need 2).
	r.Required = 2
	if days > 180 {
		r.Required = 3
	}
	return r
}

// CrtshBase is the crt.sh endpoint (overridden in tests).
var CrtshBase = "https://crt.sh/"

type crtEntry struct {
	IssuerName string `json:"issuer_name"`
	CommonName string `json:"common_name"`
	NameValue  string `json:"name_value"`
	NotBefore  string `json:"not_before"`
	SerialNum  string `json:"serial_number"`
}

// SearchCrtsh lists certificates for domain (and its subdomains) logged in
// CT within the last `days` days, grouped by issuer. Precertificate and
// final certificate pairs are merged by serial number.
func SearchCrtsh(ctx context.Context, client *http.Client, domain string, days int, now time.Time) *model.CTSearch {
	s := &model.CTSearch{Domain: domain, Days: days}
	u := CrtshBase + "?q=" + url.QueryEscape("%."+domain) + "&output=json&exclude=expired"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		s.Error = err.Error()
		return s
	}
	req.Header.Set("User-Agent", "qcertchecker")
	resp, err := client.Do(req)
	if err != nil {
		s.Error = err.Error()
		return s
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		s.Error = "crt.sh: HTTP " + resp.Status
		return s
	}
	var entries []crtEntry
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&entries); err != nil {
		s.Error = "crt.sh: " + err.Error()
		return s
	}
	cutoff := now.AddDate(0, 0, -days)
	seen := map[string]bool{}
	byIssuer := map[string]int{}
	for _, e := range entries {
		nb, err := time.Parse("2006-01-02T15:04:05", strings.TrimSuffix(e.NotBefore, "Z"))
		if err != nil || nb.Before(cutoff) {
			continue
		}
		if seen[e.SerialNum] {
			continue
		}
		seen[e.SerialNum] = true
		byIssuer[e.IssuerName]++
		s.Total++
	}
	for iss, n := range byIssuer {
		s.Issuers = append(s.Issuers, model.CTIssuer{Issuer: iss, Count: n})
	}
	sort.Slice(s.Issuers, func(i, j int) bool { return s.Issuers[i].Count > s.Issuers[j].Count })
	return s
}
