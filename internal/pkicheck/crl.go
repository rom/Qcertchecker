package pkicheck

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// MaxCRLSize bounds CRL downloads.
const MaxCRLSize = 32 << 20

// CheckCRL downloads the certificate's first HTTP CRL distribution point,
// verifies its signature with the issuer, and looks for the serial.
func CheckCRL(ctx context.Context, client *http.Client, cert, issuer *x509.Certificate, now time.Time) *model.CRLCheck {
	var url string
	for _, u := range cert.CRLDistributionPoints {
		if strings.HasPrefix(strings.ToLower(u), "http://") || strings.HasPrefix(strings.ToLower(u), "https://") {
			url = u
			break
		}
	}
	if url == "" {
		return nil
	}
	r := &model.CRLCheck{URL: url}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		r.Error = "HTTP " + resp.Status
		return r
	}
	der, err := io.ReadAll(io.LimitReader(resp.Body, MaxCRLSize+1))
	r.FetchMs = int(time.Since(start).Milliseconds())
	if err != nil {
		r.Error = err.Error()
		return r
	}
	if len(der) > MaxCRLSize {
		r.Error = "CRL larger than 32 MB; not checked"
		return r
	}
	r.Size = len(der)
	rl, err := x509.ParseRevocationList(der)
	if err != nil {
		r.Error = "malformed CRL: " + err.Error()
		return r
	}
	r.ThisUpdate = rl.ThisUpdate
	if !rl.NextUpdate.IsZero() {
		nu := rl.NextUpdate
		r.NextUpdate = &nu
	}
	r.Entries = len(rl.RevokedCertificateEntries)
	if err := rl.CheckSignatureFrom(issuer); err != nil {
		r.SignatureError = err.Error()
	} else {
		r.SignatureValid = true
	}
	for _, e := range rl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			r.Revoked = true
			t := e.RevocationTime
			r.RevokedAt = &t
			r.Reason = reasonName(e.ReasonCode)
			break
		}
	}
	return r
}
