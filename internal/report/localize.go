package report

import (
	"encoding/json"

	"github.com/rom/qcertchecker/internal/i18n"
	"github.com/rom/qcertchecker/internal/model"
)

// Localize returns a copy of r with finding titles and grade-cap reasons
// translated into lang (the web GUI renders these strings directly).
// Machine values (severities, statuses, enums) are left untouched.
func Localize(r *model.ScanResult, lang string) *model.ScanResult {
	lang = i18n.Normalize(lang)
	if r == nil || lang == "en" {
		return r
	}
	b, err := json.Marshal(r)
	if err != nil {
		return r
	}
	var c model.ScanResult
	if json.Unmarshal(b, &c) != nil {
		return r
	}
	fs := func(f []model.Finding) {
		for i := range f {
			f[i].Title = i18n.Title(lang, f[i].Title)
		}
	}
	certs := func(cs []model.CertInfo) {
		for i := range cs {
			fs(cs[i].Findings)
		}
	}
	for i := range c.Services {
		s := &c.Services[i]
		fs(s.Findings)
		if s.Quantum != nil {
			s.Quantum.Verdict = i18n.T(lang, s.Quantum.Verdict)
		}
		if s.TLS != nil {
			for j := range s.TLS.Vulnerabilities {
				s.TLS.Vulnerabilities[j].Name = i18n.T(lang, s.TLS.Vulnerabilities[j].Name)
			}
		}
		for j, g := range s.GradeCaps {
			s.GradeCaps[j] = i18n.Title(lang, g)
		}
		if s.TLS != nil {
			for _, ch := range s.TLS.Chains {
				certs(ch)
			}
		}
		if s.SSH != nil {
			certs(s.SSH.HostKeys)
		}
	}
	for i := range c.Files {
		certs(c.Files[i].Items)
	}
	for i := range c.Mail {
		fs(c.Mail[i].Findings)
	}
	return &c
}
