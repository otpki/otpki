package aia

import (
	"context"
	"fmt"
	"strings"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/tmpl"
	"github.com/otpki/otpki-pkg/uris"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	"github.com/samber/oops"
)

// This is the expected path to be present on any VS hosted IssuerUri
const BaseIssuerURI = "/v1/validation/certificates/{{.CertificateId}}/certificate.cer"

type IssuerURITemplate struct {
	IssuerCN, IssuerDN, Serial, CertificateAuthorityName, VSpath, CertificateId string //nolint:revive // Preserve existing URI template field names.
}

func RenderAllIssuerUris(ctx context.Context, cdpTemplates []string, ca *caPB.CertificateAuthority, signingCert *x509.Certificate, caCertID uuid.UUID) ([]string, error) {
	_ = ctx // Only Enterprise reads regional endpoints from the context.

	if len(cdpTemplates) < 1 {
		return []string{}, nil
	}
	issuer := IssuerURITemplateFromCA(signingCert, ca, caCertID)
	var data any = issuer
	if caCertID == uuid.Nil {
		data = struct {
			IssuerCN, IssuerDN, Serial, CertificateAuthorityName string
		}{issuer.IssuerCN, issuer.IssuerDN, issuer.Serial, issuer.CertificateAuthorityName}
	}
	out, err := tmpl.RenderAll(data, cdpTemplates)
	if err != nil {
		if caCertID == uuid.Nil {
			return nil, fmt.Errorf("render issuer URI without a certificate ID: %w", err)
		}
		return out, err
	}
	for i := range out {
		if before, _, found := strings.Cut(out[i], BaseIssuerURI); found {
			if caCertID == uuid.Nil {
				return nil, fmt.Errorf("issuer certificate ID is required for the validation service URL")
			}
			out[i] = before + strings.ReplaceAll(BaseIssuerURI, "{{.CertificateId}}", issuer.CertificateId)
		}
		normalized, err := uris.Normalize(out[i])
		if err != nil {
			return nil, oops.Errorf("normalize rendered issuer URI %q: %w", out[i], err)
		}
		out[i] = normalized
	}
	return out, nil
}

func IssuerURITemplateFromCA(signingCert *x509.Certificate, ca *caPB.CertificateAuthority, caCertID uuid.UUID) *IssuerURITemplate {
	return &IssuerURITemplate{
		CertificateId:            uris.EncodeComponent(caCertID.String()),
		IssuerCN:                 uris.EncodeComponent(signingCert.Subject.CommonName),
		IssuerDN:                 uris.EncodeComponent(signingCert.Subject.String()),
		Serial:                   uris.EncodeComponent(signingCert.SerialNumber.String()),
		CertificateAuthorityName: uris.EncodeComponent(ca.GetName()),
		VSpath:                   BaseIssuerURI,
	}
}
