// Package certcache persists every certificate (and SSH host key) seen by
// a scan or file analysis, and compares each new observation with the
// cached copy to report certificates that are new, unchanged or changed —
// and exactly which fields changed. Patterns can exclude certificates from
// caching, and cached entries can be dropped.
package certcache

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// Entry is one cached certificate, identified by where it was seen.
type Entry struct {
	Key                string    `json:"key"`
	Location           string    `json:"location"` // host:port or file name
	Kind               string    `json:"kind"`
	FingerprintSHA256  string    `json:"fingerprintSha256"`
	SPKISHA256         string    `json:"spkiSha256,omitempty"`
	Subject            string    `json:"subject,omitempty"`
	Issuer             string    `json:"issuer,omitempty"`
	SANs               []string  `json:"sans,omitempty"`
	Serial             string    `json:"serial,omitempty"`
	NotBefore          time.Time `json:"notBefore,omitzero"`
	NotAfter           time.Time `json:"notAfter,omitzero"`
	KeyAlgorithm       string    `json:"keyAlgorithm,omitempty"`
	KeyBits            int       `json:"keyBits,omitempty"`
	SignatureAlgorithm string    `json:"signatureAlgorithm,omitempty"`
	Chain              []string  `json:"chain,omitempty"` // fingerprints of the rest of the served chain
	SSHPrincipals      []string  `json:"sshPrincipals,omitempty"`
	PEM                string    `json:"pem,omitempty"`
	FirstSeen          time.Time `json:"firstSeen"`
	LastSeen           time.Time `json:"lastSeen"`
	// History records earlier fingerprints, newest first.
	History []HistoryItem `json:"history,omitempty"`
}

// HistoryItem is a superseded version of an entry.
type HistoryItem struct {
	FingerprintSHA256 string    `json:"fingerprintSha256"`
	Subject           string    `json:"subject,omitempty"`
	Issuer            string    `json:"issuer,omitempty"`
	NotAfter          time.Time `json:"notAfter,omitzero"`
	FirstSeen         time.Time `json:"firstSeen"`
	ReplacedAt        time.Time `json:"replacedAt"`
	Changes           []string  `json:"changes,omitempty"`
}

type fileData struct {
	Version  int               `json:"version"`
	Excludes []string          `json:"excludes,omitempty"`
	Entries  map[string]*Entry `json:"entries"`
}

// Store is a JSON-file backed certificate cache, safe for concurrent use.
type Store struct {
	path string
	mu   sync.Mutex
	data fileData
}

// maxHistory bounds each entry's history.
const maxHistory = 20

// DefaultPath is <user cache dir>/qcertchecker/certcache.json.
func DefaultPath() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "qcertchecker", "certcache.json")
}

// Open loads (or initialises) the cache at path.
func Open(path string) (*Store, error) {
	s := &Store{path: path, data: fileData{Version: 1, Entries: map[string]*Entry{}}}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, err
	}
	if err := json.Unmarshal(b, &s.data); err != nil {
		return nil, fmt.Errorf("certificate cache %s is corrupt: %w", path, err)
	}
	if s.data.Entries == nil {
		s.data.Entries = map[string]*Entry{}
	}
	return s, nil
}

// Path returns the cache file location.
func (s *Store) Path() string { return s.path }

// Save writes the cache atomically.
func (s *Store) Save() error {
	s.mu.Lock()
	b, err := json.MarshalIndent(s.data, "", "  ")
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Entries returns a sorted copy of all entries.
func (s *Store) Entries() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Entry, 0, len(s.data.Entries))
	for _, e := range s.data.Entries {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// Excludes returns the exclusion patterns.
func (s *Store) Excludes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.data.Excludes...)
}

// AddExclude adds a pattern (idempotent) and drops entries it matches.
func (s *Store) AddExclude(p string) int {
	p = strings.TrimSpace(p)
	if p == "" {
		return 0
	}
	s.mu.Lock()
	found := false
	for _, x := range s.data.Excludes {
		if x == p {
			found = true
		}
	}
	if !found {
		s.data.Excludes = append(s.data.Excludes, p)
		sort.Strings(s.data.Excludes)
	}
	s.mu.Unlock()
	return s.Drop(p)
}

// RemoveExclude removes a pattern, reporting whether it existed.
func (s *Store) RemoveExclude(p string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.data.Excludes {
		if x == p {
			s.data.Excludes = append(s.data.Excludes[:i], s.data.Excludes[i+1:]...)
			return true
		}
	}
	return false
}

// Drop deletes every entry matching pattern and returns how many.
func (s *Store) Drop(pattern string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, e := range s.data.Entries {
		if Match(pattern, e.Key, e.Location, e.FingerprintSHA256, e.Subject, e.SANs) {
			delete(s.data.Entries, k)
			n++
		}
	}
	return n
}

// Clear removes every entry (exclusions are kept).
func (s *Store) Clear() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.data.Entries)
	s.data.Entries = map[string]*Entry{}
	return n
}

// Match reports whether pattern selects a certificate. A pattern matches
// (case-insensitively, with * and ? globs) the cache key, the location
// ("host:port", "host", file name), a SHA-256 fingerprint prefix (with or
// without colons, at least 8 hex digits), the subject, its CN, or any SAN.
// "cn=", "san=", "fp=", "host=" and "key=" prefixes restrict the field.
func Match(pattern, key, location, fingerprint, subject string, sans []string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return false
	}
	field := ""
	if i := strings.Index(p, "="); i > 0 && strings.Contains("cn san fp host key", p[:i]) {
		field, p = p[:i], p[i+1:]
	}
	glob := func(v string) bool {
		v = strings.ToLower(v)
		if v == p {
			return true
		}
		ok, _ := path.Match(p, v)
		return ok
	}
	host := location
	if h, _, ok := strings.Cut(location, ":"); ok && !strings.Contains(location, "[") {
		host = h
	}
	cn := ""
	for _, part := range strings.Split(subject, ",") {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(part)), "CN=") {
			cn = strings.TrimSpace(part)[3:]
		}
	}
	fpMatch := func() bool {
		norm := func(x string) string {
			x = strings.ToLower(strings.ReplaceAll(x, ":", ""))
			return strings.TrimPrefix(x, "sha256")
		}
		pp := norm(p)
		return len(pp) >= 8 && fingerprint != "" && strings.HasPrefix(norm(fingerprint), pp)
	}
	sanMatch := func() bool {
		for _, s := range sans {
			if glob(strings.TrimPrefix(strings.TrimPrefix(s, "DNS:"), "IP:")) || glob(s) {
				return true
			}
		}
		return false
	}
	switch field {
	case "cn":
		return glob(cn)
	case "san":
		return sanMatch()
	case "fp":
		return fpMatch()
	case "host":
		return glob(host) || glob(location)
	case "key":
		return glob(key)
	}
	return glob(key) || glob(location) || glob(host) || fpMatch() || glob(subject) || (cn != "" && glob(cn)) || sanMatch()
}

func (s *Store) excluded(key, loc string, c *model.CertInfo) bool {
	for _, p := range s.data.Excludes {
		if Match(p, key, loc, c.FingerprintSHA256, c.Subject, c.SANs) {
			return true
		}
	}
	return false
}

// observe compares c with the cache entry key and updates the cache.
func (s *Store) observe(key, loc string, c *model.CertInfo, chain []string, now time.Time) *model.CertChange {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.FingerprintSHA256 == "" {
		return nil
	}
	if s.excluded(key, loc, c) {
		return &model.CertChange{Status: model.ChangeExcluded, CacheKey: key}
	}
	cur := entryFrom(key, loc, c, chain, now)
	old, ok := s.data.Entries[key]
	if !ok {
		s.data.Entries[key] = cur
		fs := now
		return &model.CertChange{Status: model.ChangeNew, CacheKey: key, FirstSeen: &fs}
	}
	first, last := old.FirstSeen, old.LastSeen
	ch := &model.CertChange{CacheKey: key, FirstSeen: &first, LastSeen: &last}
	diffs, renewal := diff(old, cur)
	if len(diffs) == 0 {
		ch.Status = model.ChangeUnchanged
		old.LastSeen = now
		if old.PEM == "" {
			old.PEM = cur.PEM
		}
		return ch
	}
	ch.Status, ch.Changes, ch.Renewal = model.ChangeChanged, diffs, renewal
	if old.FingerprintSHA256 != cur.FingerprintSHA256 {
		ch.PreviousFingerprint = old.FingerprintSHA256
		cur.History = append([]HistoryItem{{FingerprintSHA256: old.FingerprintSHA256, Subject: old.Subject, Issuer: old.Issuer,
			NotAfter: old.NotAfter, FirstSeen: old.FirstSeen, ReplacedAt: now, Changes: diffs}}, old.History...)
		if len(cur.History) > maxHistory {
			cur.History = cur.History[:maxHistory]
		}
		cur.FirstSeen = now
	} else {
		// Same certificate, but the served chain changed.
		cur.History, cur.FirstSeen = old.History, old.FirstSeen
	}
	s.data.Entries[key] = cur
	return ch
}

func entryFrom(key, loc string, c *model.CertInfo, chain []string, now time.Time) *Entry {
	e := &Entry{Key: key, Location: loc, Kind: c.Kind, FingerprintSHA256: c.FingerprintSHA256, SPKISHA256: c.SPKISHA256,
		Subject: c.Subject, Issuer: c.Issuer, SANs: append([]string(nil), c.SANs...), Serial: c.Serial,
		KeyAlgorithm: c.KeyAlgorithm, KeyBits: c.KeyBits, SignatureAlgorithm: c.SignatureAlgorithm, Chain: chain,
		SSHPrincipals: c.SSHPrincipals, PEM: c.PEM, FirstSeen: now, LastSeen: now}
	if c.NotBefore != nil {
		e.NotBefore = *c.NotBefore
	}
	if c.NotAfter != nil {
		e.NotAfter = *c.NotAfter
	}
	return e
}

// diff lists the changed fields and whether the change looks like a
// routine renewal (same subject, issuer, names and key type).
func diff(a, b *Entry) ([]string, bool) {
	var d []string
	str := func(name, x, y string) {
		if x != y {
			d = append(d, fmt.Sprintf("%s: %s → %s", name, orNone(x), orNone(y)))
		}
	}
	identity := true
	str("subject", a.Subject, b.Subject)
	str("issuer", a.Issuer, b.Issuer)
	if a.Subject != b.Subject || a.Issuer != b.Issuer {
		identity = false
	}
	added, removed := setDiff(a.SANs, b.SANs)
	if len(added) > 0 {
		d = append(d, "names added: "+strings.Join(added, ", "))
	}
	if len(removed) > 0 {
		d = append(d, "names removed: "+strings.Join(removed, ", "))
		identity = false
	}
	ka, kb := keyDesc(a), keyDesc(b)
	str("public key", ka, kb)
	if ka != kb {
		identity = false
	}
	if a.SPKISHA256 != b.SPKISHA256 && ka == kb && a.SPKISHA256 != "" {
		d = append(d, "key pair rotated (same algorithm and size)")
	}
	str("signature algorithm", a.SignatureAlgorithm, b.SignatureAlgorithm)
	str("serial", a.Serial, b.Serial)
	if !a.NotBefore.Equal(b.NotBefore) || !a.NotAfter.Equal(b.NotAfter) {
		d = append(d, fmt.Sprintf("validity: %s–%s → %s–%s", day(a.NotBefore), day(a.NotAfter), day(b.NotBefore), day(b.NotAfter)))
	}
	if strings.Join(a.SSHPrincipals, ",") != strings.Join(b.SSHPrincipals, ",") {
		d = append(d, "SSH principals: "+strings.Join(a.SSHPrincipals, ",")+" → "+strings.Join(b.SSHPrincipals, ","))
		identity = false
	}
	if a.FingerprintSHA256 == b.FingerprintSHA256 {
		if strings.Join(a.Chain, ",") != strings.Join(b.Chain, ",") {
			d = append(d, fmt.Sprintf("served chain changed (%d → %d intermediate/root certificates)", len(a.Chain), len(b.Chain)))
		}
		return d, false
	}
	if len(d) == 0 {
		d = append(d, "fingerprint: "+short(a.FingerprintSHA256)+" → "+short(b.FingerprintSHA256))
	}
	return d, identity && !b.NotAfter.Before(a.NotAfter)
}

func keyDesc(e *Entry) string {
	if e.KeyBits > 0 {
		return e.KeyAlgorithm + " " + strconv.Itoa(e.KeyBits)
	}
	return e.KeyAlgorithm
}

func setDiff(a, b []string) (added, removed []string) {
	in := func(l []string, x string) bool {
		for _, y := range l {
			if y == x {
				return true
			}
		}
		return false
	}
	for _, x := range b {
		if !in(a, x) {
			added = append(added, x)
		}
	}
	for _, x := range a {
		if !in(b, x) {
			removed = append(removed, x)
		}
	}
	return
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func day(t time.Time) string {
	if t.IsZero() {
		return "?"
	}
	return t.UTC().Format("2006-01-02")
}

func short(fp string) string {
	if len(fp) > 23 {
		return fp[:23] + "…"
	}
	return fp
}

// Apply compares every certificate in r with the cache, records the result
// on each certificate (CertInfo.Change), adds "change" findings to the
// owning service or file item, and updates the cache in memory (call Save
// to persist). Change findings do not alter grades.
func (s *Store) Apply(r *model.ScanResult, now time.Time) {
	for si := range r.Services {
		sv := &r.Services[si]
		loc := fmt.Sprintf("%s:%d", sv.Host, sv.Port)
		if sv.TLS != nil {
			seen := map[string]bool{}
			for ci := range sv.TLS.Chains {
				ch := sv.TLS.Chains[ci]
				if len(ch) == 0 {
					continue
				}
				kind := "tls"
				if sv.Protocol == "quic" {
					kind = "quic"
				}
				key := loc + "#" + kind + ":" + familyKey(ch[0])
				if seen[key] {
					key = fmt.Sprintf("%s#%s:%s:%d", loc, kind, familyKey(ch[0]), ci+1)
				}
				seen[key] = true
				var rest []string
				for _, c := range ch[1:] {
					rest = append(rest, c.FingerprintSHA256)
				}
				chg := s.observe(key, loc, &ch[0], rest, now)
				ch[0].Change = chg
				sv.Findings = append(sv.Findings, changeFindings("Certificate", chg)...)
			}
		}
		if sv.SSH != nil {
			for hi := range sv.SSH.HostKeys {
				hk := &sv.SSH.HostKeys[hi]
				key := loc + "#ssh:" + strings.TrimSuffix(hk.SSHKeyType, "-cert-v01@openssh.com")
				if hk.Kind == "ssh-certificate" {
					key += ":cert"
				}
				chg := s.observe(key, loc, hk, nil, now)
				hk.Change = chg
				what := "SSH host key (" + hk.KeyAlgorithm + ")"
				if hk.Kind == "ssh-certificate" {
					what = "SSH host certificate (" + hk.KeyAlgorithm + ")"
				}
				sv.Findings = append(sv.Findings, changeFindings(what, chg)...)
			}
		}
		model.SortFindings(sv.Findings)
	}
	for fi := range r.Files {
		fr := &r.Files[fi]
		for ii := range fr.Items {
			it := &fr.Items[ii]
			key := fmt.Sprintf("file:%s#%d", fr.Name, ii+1)
			if it.Kind == "private-key" || it.Kind == "ssh-private-key" {
				it.PEM = "" // never cache private keys
			}
			chg := s.observe(key, fr.Name, it, nil, now)
			it.Change = chg
			it.Findings = append(it.Findings, changeFindings(itemLabel(it), chg)...)
			model.SortFindings(it.Findings)
		}
	}
}

func itemLabel(c *model.CertInfo) string {
	switch c.Kind {
	case "x509-certificate":
		return "Certificate"
	case "ssh-certificate":
		return "SSH certificate"
	}
	return "Key"
}

func familyKey(c model.CertInfo) string {
	if c.KeyFamily != "" {
		return c.KeyFamily
	}
	return "cert"
}

// changeFindings turns a comparison into a finding of category "change":
// info for new/unchanged/renewed, low for a key rotation or other content
// change that keeps the identity, medium when the identity changed
// (issuer, subject, names removed, key type) — worth a human look.
func changeFindings(what string, c *model.CertChange) []model.Finding {
	if c == nil {
		return nil
	}
	f := func(sev model.Severity, title, detail string) []model.Finding {
		return []model.Finding{{Severity: sev, Category: "change", Title: title, Detail: detail}}
	}
	switch c.Status {
	case model.ChangeNew:
		return f(model.SevInfo, what+" seen for the first time", "Cached as "+c.CacheKey+"; later scans will report any change.")
	case model.ChangeUnchanged:
		return f(model.SevOK, what+" unchanged since last check", fmt.Sprintf("First seen %s, last checked %s.", c.FirstSeen.UTC().Format("2006-01-02 15:04"), c.LastSeen.UTC().Format("2006-01-02 15:04")))
	case model.ChangeChanged:
		detail := strings.Join(c.Changes, "; ")
		if c.LastSeen != nil {
			detail += fmt.Sprintf(" (previous check %s)", c.LastSeen.UTC().Format("2006-01-02 15:04"))
		}
		switch {
		case c.Renewal:
			return f(model.SevInfo, what+" renewed since last check", detail)
		case identityChange(c.Changes):
			return f(model.SevMedium, what+" changed since last check", detail)
		default:
			return f(model.SevLow, what+" content changed since last check", detail)
		}
	}
	return nil
}

func identityChange(ch []string) bool {
	for _, c := range ch {
		for _, p := range []string{"subject:", "issuer:", "names removed", "public key:", "SSH principals"} {
			if strings.HasPrefix(c, p) {
				return true
			}
		}
	}
	return false
}
