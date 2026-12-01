// Package pkicheck checks the revocation and transparency infrastructure
// behind a served certificate: a live OCSP query (RFC 6960) with response
// signature and freshness checks, the CRL (RFC 5280) with signature,
// freshness and the certificate's serial, Signed Certificate Timestamps
// against the browsers' CT policies, and (opt-in) recent issuance seen in
// CT logs through crt.sh.
package pkicheck

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

var (
	oidSHA1        = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidOCSPBasic   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidOCSPSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9}
	oidMustStaple  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}
)

type certID struct {
	HashAlgorithm  pkix.AlgorithmIdentifier
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

type ocspRequest struct {
	TBS struct {
		RequestList []struct {
			Cert certID
		}
	}
}

// issuerKeyHash is SHA-1 over the issuer's subjectPublicKey BIT STRING value.
func issuerKeyHash(issuer *x509.Certificate) ([]byte, error) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(issuer.RawSubjectPublicKeyInfo, &spki); err != nil {
		return nil, err
	}
	h := sha1.Sum(spki.PublicKey.RightAlign())
	return h[:], nil
}

// Request builds a DER OCSP request for cert.
func Request(cert, issuer *x509.Certificate) ([]byte, error) {
	kh, err := issuerKeyHash(issuer)
	if err != nil {
		return nil, err
	}
	nh := sha1.Sum(issuer.RawSubject)
	var r ocspRequest
	r.TBS.RequestList = append(r.TBS.RequestList, struct{ Cert certID }{certID{
		HashAlgorithm:  pkix.AlgorithmIdentifier{Algorithm: oidSHA1, Parameters: asn1.NullRawValue},
		IssuerNameHash: nh[:], IssuerKeyHash: kh, SerialNumber: cert.SerialNumber}})
	return asn1.Marshal(r)
}

type responseASN1 struct {
	Status   asn1.Enumerated
	Response struct {
		Type     asn1.ObjectIdentifier
		Response []byte
	} `asn1:"explicit,tag:0,optional"`
}

type basicResponse struct {
	TBS       asn1.RawValue
	SigAlg    pkix.AlgorithmIdentifier
	Signature asn1.BitString
	Certs     []asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

type responseData struct {
	Raw         asn1.RawContent
	Version     int `asn1:"optional,explicit,default:0,tag:0"`
	ResponderID asn1.RawValue
	ProducedAt  time.Time `asn1:"generalized"`
	Responses   []singleResponse
	Extensions  []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

type singleResponse struct {
	Cert       certID
	Status     asn1.RawValue
	ThisUpdate time.Time        `asn1:"generalized"`
	NextUpdate time.Time        `asn1:"generalized,explicit,tag:0,optional"`
	Extensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

type revokedInfo struct {
	RevocationTime time.Time       `asn1:"generalized"`
	Reason         asn1.Enumerated `asn1:"explicit,tag:0,optional"`
}

var sigAlgs = map[string]x509.SignatureAlgorithm{
	"1.2.840.113549.1.1.5":  x509.SHA1WithRSA,
	"1.2.840.113549.1.1.11": x509.SHA256WithRSA,
	"1.2.840.113549.1.1.12": x509.SHA384WithRSA,
	"1.2.840.113549.1.1.13": x509.SHA512WithRSA,
	"1.2.840.10045.4.1":     x509.ECDSAWithSHA1,
	"1.2.840.10045.4.3.2":   x509.ECDSAWithSHA256,
	"1.2.840.10045.4.3.3":   x509.ECDSAWithSHA384,
	"1.2.840.10045.4.3.4":   x509.ECDSAWithSHA512,
	"1.3.101.112":           x509.PureEd25519,
}

var reasons = []string{"unspecified", "keyCompromise", "cACompromise", "affiliationChanged", "superseded",
	"cessationOfOperation", "certificateHold", "", "removeFromCRL", "privilegeWithdrawn", "aACompromise"}

func reasonName(r int) string {
	if r >= 0 && r < len(reasons) && reasons[r] != "" {
		return reasons[r]
	}
	return fmt.Sprintf("reason %d", r)
}

// ParseResponse decodes and verifies a DER OCSP response for cert.
func ParseResponse(der []byte, cert, issuer *x509.Certificate, now time.Time) (*model.OCSPCheck, error) {
	var resp responseASN1
	if _, err := asn1.Unmarshal(der, &resp); err != nil {
		return nil, fmt.Errorf("malformed OCSP response: %w", err)
	}
	if resp.Status != 0 {
		names := map[int]string{1: "malformedRequest", 2: "internalError", 3: "tryLater", 5: "sigRequired", 6: "unauthorized"}
		return nil, fmt.Errorf("OCSP responder answered %s (%d)", names[int(resp.Status)], resp.Status)
	}
	if !resp.Response.Type.Equal(oidOCSPBasic) {
		return nil, errors.New("not a basic OCSP response")
	}
	var basic basicResponse
	if _, err := asn1.Unmarshal(resp.Response.Response, &basic); err != nil {
		return nil, fmt.Errorf("malformed basic OCSP response: %w", err)
	}
	var data responseData
	if _, err := asn1.Unmarshal(basic.TBS.FullBytes, &data); err != nil {
		return nil, fmt.Errorf("malformed OCSP response data: %w", err)
	}
	r := &model.OCSPCheck{ProducedAt: data.ProducedAt}
	// Find the response for our certificate.
	var single *singleResponse
	for i := range data.Responses {
		if data.Responses[i].Cert.SerialNumber != nil && data.Responses[i].Cert.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			single = &data.Responses[i]
		}
	}
	if single == nil {
		return nil, errors.New("OCSP response does not cover this certificate")
	}
	r.ThisUpdate = single.ThisUpdate
	if !single.NextUpdate.IsZero() {
		nu := single.NextUpdate
		r.NextUpdate = &nu
	}
	switch single.Status.Tag {
	case 0:
		r.Status = "good"
	case 1:
		r.Status = "revoked"
		var ri revokedInfo
		if _, err := asn1.UnmarshalWithParams(single.Status.FullBytes, &ri, "tag:1"); err == nil {
			t := ri.RevocationTime
			r.RevokedAt = &t
			r.Reason = reasonName(int(ri.Reason))
		}
	default:
		r.Status = "unknown"
	}
	// Signature: by the issuer, or by a delegated responder certificate
	// issued by it with the OCSPSigning EKU.
	alg, ok := sigAlgs[basic.SigAlg.Algorithm.String()]
	if !ok {
		r.SignatureError = "unsupported signature algorithm " + basic.SigAlg.Algorithm.String()
		return r, nil
	}
	sig := basic.Signature.RightAlign()
	if issuer.CheckSignature(alg, basic.TBS.FullBytes, sig) == nil {
		r.Signer, r.SignatureValid = "issuer", true
	} else {
		r.SignatureError = "signature does not verify with the issuer key"
		for _, raw := range basic.Certs {
			rc, err := x509.ParseCertificate(raw.FullBytes)
			if err != nil || rc.CheckSignature(alg, basic.TBS.FullBytes, sig) != nil {
				continue
			}
			if rc.CheckSignatureFrom(issuer) != nil {
				r.SignatureError = "delegated responder certificate not issued by the certificate's issuer"
				break
			}
			eku := false
			for _, u := range rc.ExtKeyUsage {
				if u == x509.ExtKeyUsageOCSPSigning {
					eku = true
				}
			}
			if !eku {
				r.SignatureError = "delegated responder certificate lacks the OCSPSigning EKU"
				break
			}
			if now.After(rc.NotAfter) || now.Before(rc.NotBefore) {
				r.SignatureError = "delegated responder certificate is not valid now"
				break
			}
			r.Signer, r.SignatureValid, r.SignatureError = "delegated responder", true, ""
			break
		}
	}
	return r, nil
}

// HasMustStaple reports whether cert carries the TLS Feature status_request
// extension (RFC 7633, "OCSP Must-Staple").
func HasMustStaple(cert *x509.Certificate) bool {
	for _, e := range cert.Extensions {
		if e.Id.Equal(oidMustStaple) {
			var feats []int
			if _, err := asn1.Unmarshal(e.Value, &feats); err == nil {
				for _, f := range feats {
					if f == 5 {
						return true
					}
				}
			}
		}
	}
	return false
}

// QueryOCSP POSTs an OCSP request to the certificate's first responder URL.
func QueryOCSP(ctx context.Context, client *http.Client, cert, issuer *x509.Certificate, now time.Time) *model.OCSPCheck {
	if len(cert.OCSPServer) == 0 {
		return nil
	}
	url := cert.OCSPServer[0]
	req, err := Request(cert, issuer)
	if err != nil {
		return &model.OCSPCheck{URL: url, Error: err.Error()}
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(req))
	if err != nil {
		return &model.OCSPCheck{URL: url, Error: err.Error()}
	}
	hr.Header.Set("Content-Type", "application/ocsp-request")
	start := time.Now()
	resp, err := client.Do(hr)
	if err != nil {
		return &model.OCSPCheck{URL: url, Error: err.Error()}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	ms := int(time.Since(start).Milliseconds())
	if err != nil {
		return &model.OCSPCheck{URL: url, Error: err.Error(), ResponseMs: ms}
	}
	if resp.StatusCode != http.StatusOK {
		return &model.OCSPCheck{URL: url, Error: "HTTP " + resp.Status, ResponseMs: ms}
	}
	r, err := ParseResponse(body, cert, issuer, now)
	if err != nil {
		return &model.OCSPCheck{URL: url, Error: err.Error(), ResponseMs: ms}
	}
	r.URL, r.ResponseMs = url, ms
	return r
}

func sha1Sum(b []byte) []byte {
	h := sha1.Sum(b)
	return h[:]
}
