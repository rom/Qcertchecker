// Package i18n translates qcertchecker's report labels, enum values and
// finding titles. English strings are the message keys: T returns the
// translation from the catalog of the requested language, or the English
// key itself when there is none. Finding titles are matched exactly first,
// then against regular-expression patterns for titles that embed values
// (key sizes, days, algorithm names…).
//
// Adding a language: add its code to Languages and a catalog (labels and
// titles) plus patterns, following sv.go.
package i18n

import (
	"regexp"
	"strconv"
	"strings"
)

// Languages lists the supported language codes; the first is the default.
var Languages = []string{"en", "sv"}

type pattern struct {
	re   *regexp.Regexp
	repl string
}

var (
	catalogs = map[string]map[string]string{}
	patterns = map[string][]pattern{}
)

func register(lang string, cat map[string]string, pats [][2]string) {
	catalogs[lang] = cat
	for _, p := range pats {
		patterns[lang] = append(patterns[lang], pattern{regexp.MustCompile("^" + p[0] + "$"), p[1]})
	}
}

// Normalize maps "sv-SE", "SV", "sv_FI" … to a supported code ("sv"), and
// anything unknown or empty to "en".
func Normalize(code string) string {
	c := strings.ToLower(strings.TrimSpace(code))
	if i := strings.IndexAny(c, "-_;,."); i >= 0 {
		c = c[:i]
	}
	for _, l := range Languages {
		if c == l {
			return l
		}
	}
	return "en"
}

// FromAcceptLanguage picks the first supported language of an HTTP
// Accept-Language header.
func FromAcceptLanguage(h string) string {
	for _, part := range strings.Split(h, ",") {
		if l := Normalize(part); l != "en" || strings.HasPrefix(strings.ToLower(strings.TrimSpace(part)), "en") {
			return l
		}
	}
	return "en"
}

// T translates a label or format string.
func T(lang, s string) string {
	if lang == "" || lang == "en" {
		return s
	}
	if v, ok := catalogs[lang][s]; ok {
		return v
	}
	return s
}

// Title translates a finding title, including titles prefixed by a role
// ("Leaf: …", "Host key Ed25519: …", "Intermediate (chain 2): …").
func Title(lang, s string) string { return title(lang, s, 0) }

func title(lang, s string, depth int) string {
	if lang == "" || lang == "en" || s == "" || depth > 4 {
		return s
	}
	if v, ok := catalogs[lang][s]; ok {
		return v
	}
	// Role or grade prefix ("Leaf: …", "Host key RSA: …", "B: …").
	if i := strings.Index(s, ": "); i > 0 && i < 40 {
		head, tail := s[:i], s[i+2:]
		if gradeRe.MatchString(head) || headRole(lang, head) != head {
			return headRole(lang, head) + ": " + title(lang, tail, depth+1)
		}
	}
	if v, ok := applyPatterns(lang, s, depth); ok {
		return v
	}
	return s
}

var gradeRe = regexp.MustCompile(`^([A-F][+-]?|[TM])$`)

// headRole translates role prefixes such as "Leaf (chain 2)".
func headRole(lang, h string) string {
	if v := T(lang, h); v != h {
		return v
	}
	if v, ok := applyPatterns(lang, h, 0); ok {
		return v
	}
	return h
}

// applyPatterns matches s against the language's patterns; captured groups
// are themselves translated (exact catalog entry or nested pattern), so
// "Certificate expired" becomes "Certifikatet har gått ut".
func applyPatterns(lang, s string, depth int) (string, bool) {
	if depth > 3 {
		return s, false
	}
	for _, p := range patterns[lang] {
		m := p.re.FindStringSubmatch(s)
		if m == nil {
			continue
		}
		out := p.repl
		for i := len(m) - 1; i >= 1; i-- {
			c := title(lang, m[i], depth+1)
			out = strings.ReplaceAll(out, "$"+strconv.Itoa(i), c)
		}
		return out, true
	}
	return s, false
}
