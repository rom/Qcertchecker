package i18n

import (
	"regexp"
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{"sv": "sv", "sv-SE": "sv", "SV_fi": "sv", "en-GB": "en", "": "en", "de": "en"} {
		if got := Normalize(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if FromAcceptLanguage("de-DE,sv;q=0.8,en;q=0.5") != "sv" || FromAcceptLanguage("en-US,sv") != "en" {
		t.Error("FromAcceptLanguage")
	}
}

func TestTitles(t *testing.T) {
	cases := map[string]string{
		"TLS 1.0 supported": "TLS 1.0 stöds",
		"Leaf: Certificate expires within 30 days (soft limit)": "Slutcertifikat: Certifikatet går ut inom 30 dagar (mjuk gräns)",
		"Certificate expired":                                   "Certifikatet har gått ut",
		"Intermediate (chain 2): Signed with SHA-1":             "Mellancertifikat (kedja 2): Signerat med SHA-1",
		"Vulnerable to Heartbleed (CVE-2014-0160)":              "Sårbar för Heartbleed (CVE-2014-0160)",
		"B: TLS 1.0/1.1 supported":                              "B: TLS 1.0/1.1 stöds",
		"F: critical finding: Anonymous cipher suites accepted": "F: fynd (kritisk): Anonyma chiffersviter accepteras",
		"Weak RSA key (1024 bits)":                              "Svag RSA-nyckel (1024 bitar)",
		"Something entirely unknown":                            "Something entirely unknown",
	}
	for in, want := range cases {
		if got := Title("sv", in); got != want {
			t.Errorf("%q:\n got %q\nwant %q", in, got, want)
		}
		if Title("en", in) != in {
			t.Errorf("en must be identity")
		}
	}
}

// Format strings must keep their verbs in the same order.
func TestFormatVerbs(t *testing.T) {
	verbs := regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z%]`)
	for k, v := range svCatalog {
		if !strings.Contains(k, "%") {
			continue
		}
		a, b := verbs.FindAllString(k, -1), verbs.FindAllString(v, -1)
		if strings.Join(a, ",") != strings.Join(b, ",") {
			t.Errorf("verbs differ for %q: %v vs %v", k, a, b)
		}
	}
}
