package aia

import (
	"strings"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki-pkg/tmpl"
	"github.com/otpki/otpki-pkg/uris"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	revocation_listv1 "github.com/otpki/otpki/gen/otpki/public/validation/revocation_list/v1"
	"github.com/samber/oops"
)

// This is the expected path to be present on any VS hosted CDP
const BaseVsCdpURI = "/v1/validation/cdp.crl?"

type CdpURITemplate struct {
	IssuerCN, IssuerDN, Serial, CertificateAuthorityName, PartitionId, VSpath string //nolint:revive // Preserve existing URI template field names.
}

func addVsQueryString(basePath string, signingCert *x509.Certificate, partitionID string, isDelta bool) string {
	basePath += "?certHash=" + uris.EncodeComponent(helpers.GenerateCertThumbprintSHA1(signingCert))
	if partitionID != "" {
		basePath += "&partId=" + uris.EncodeComponent(partitionID)
	}
	if isDelta {
		basePath += "&freshest=true"
	}
	return basePath
}

func RenderAllCdps(cdpTemplates []string, ca *caPB.CertificateAuthorityNative, signingCert *x509.Certificate, partitionID string, isDelta bool) ([]string, error) {
	if len(cdpTemplates) < 1 {
		return []string{}, nil
	}
	data := CdpURITemplateFromCA(signingCert, ca, partitionID)
	out, err := tmpl.RenderAll(data, cdpTemplates)
	if err != nil {
		return out, err
	} else if len(out) < 1 {
		return out, nil
	}
	for i := range out {
		rendered := out[i]
		if strings.Contains(rendered, BaseVsCdpURI) {
			// Assume full control over output as it is to be a path on the VS cdp
			basePath, _, _ := strings.Cut(rendered, "?")
			out[i] = addVsQueryString(basePath, signingCert, partitionID, isDelta)
		}
		normalized, err := uris.Normalize(out[i])
		if err != nil {
			return nil, oops.Errorf("normalize rendered CDP URI %q: %w", out[i], err)
		}
		out[i] = normalized
	}
	return out, nil
}

func CdpURITemplateFromCA(signingCert *x509.Certificate, ca *caPB.CertificateAuthorityNative, partitionID string) *CdpURITemplate {
	return &CdpURITemplate{
		IssuerCN:                 uris.EncodeComponent(signingCert.Subject.CommonName),
		IssuerDN:                 uris.EncodeComponent(signingCert.Subject.String()),
		Serial:                   uris.EncodeComponent(signingCert.SerialNumber.String()),
		CertificateAuthorityName: uris.EncodeComponent(ca.Name),
		PartitionId:              uris.EncodeComponent(partitionID),
		VSpath:                   BaseVsCdpURI,
	}
}

func GetCdpQueryKey(msg *revocation_listv1.CRLDistributionPointRequest) string {
	queryKey := "?certHash=" + uris.EncodeComponent(msg.CertHash)
	if msg.PartId != "" {
		queryKey += "&partId=" + uris.EncodeComponent(msg.PartId)
	}
	if msg.Freshest {
		queryKey += "&freshest=true"
	}
	return queryKey
}

func VsCdpToQueryKey(cdpURIs []string, signingCert *x509.Certificate, partID string, isDelta bool) (string, error) {
	vsTemplateCdpURI := ""
	for _, cdpTemplatedURI := range cdpURIs {
		if strings.Contains(cdpTemplatedURI, "{{.VSpath}}") {
			vsTemplateCdpURI = cdpTemplatedURI
		}
	}
	if vsTemplateCdpURI == "" {
		return vsTemplateCdpURI, oops.Errorf("CrlDistributionPointUris does not contain VS compliant CDP uri")
	}
	return addVsQueryString("", signingCert, partID, isDelta), nil
}
