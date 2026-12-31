package x509

import (
	"context"
	"crypto/x509/pkix"
	"strings"

	stdx509 "github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki-pkg/oids"
	"github.com/otpki/otpki-pkg/tmpl"
	"github.com/otpki/otpki-pkg/uris"
	certificatev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	"github.com/otpki/otpki/pkg/aia"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
)

type uriTemplateData struct {
	CertificateAuthorityId   string //nolint:revive // Preserve existing URI template field names.
	CertificateAuthorityName string
	CertificateAuthorityKey  string
	IssuerCN                 string
	IssuerDN                 string
	Serial                   string
	PartitionId              string //nolint:revive // Preserve existing URI template field names.
	VSpath                   string
}

const vsCdpPath = "/v1/validation/cdp.crl"

func renderURIs(ctx context.Context, raws []string, ca *certificateauthorityv1.CertificateAuthority, parent *stdx509.Certificate, serial, partitionID string) ([]string, error) {
	_ = ctx // Only Enterprise reads regional endpoints from the context.

	if len(raws) == 0 {
		return nil, nil
	}
	issuerCN := templateSubjectName(parent).CommonName
	issuerDN := templateSubjectName(parent).String()
	data := uriTemplateData{
		CertificateAuthorityId:   uris.EncodeComponent(ca.GetId()),
		CertificateAuthorityName: uris.EncodeComponent(ca.GetName()),
		CertificateAuthorityKey:  uris.EncodeComponent(ca.GetKeyId()),
		IssuerCN:                 uris.EncodeComponent(issuerCN),
		IssuerDN:                 uris.EncodeComponent(issuerDN),
		Serial:                   uris.EncodeComponent(serial),
		PartitionId:              uris.EncodeComponent(partitionID),
		VSpath:                   vsCdpPath,
	}
	out, err := tmpl.RenderAll(data, raws)
	if err != nil {
		return nil, err
	}
	if parent != nil && len(parent.Raw) > 0 {
		certHash := helpers.GenerateCertThumbprintSHA1(parent)
		for i, rendered := range out {
			if strings.Contains(rendered, vsCdpPath) {
				basePath := rendered
				if before, _, ok := strings.Cut(rendered, "?"); ok {
					basePath = before
				}
				basePath += "?certHash=" + uris.EncodeComponent(certHash)
				if partitionID != "" {
					basePath += "&partId=" + uris.EncodeComponent(partitionID)
				}
				out[i] = basePath
			}
		}
	}
	for i := range out {
		normalized, err := uris.Normalize(out[i])
		if err != nil {
			return nil, x509Err.Base().Wrapf(err, "normalize rendered URI %q", out[i])
		}
		out[i] = normalized
	}
	return out, nil
}

func templateSubjectName(cert *stdx509.Certificate) pkix.Name {
	if cert == nil {
		return pkix.Name{}
	}
	return cert.Subject
}

func applyCDPAndAIA(ctx context.Context, template *stdx509.Certificate, profile *x509v1.CertificateProfileConfig, issuer *x509v1.AuthorityConfig, ca *certificateauthorityv1.CertificateAuthority, parent *stdx509.Certificate, issuerCert *certificatev1.Certificate, partitionID string) error {
	serial := template.SerialNumber.String()

	if profile.GetUseCrlDistributionPoints() {
		raws := profile.GetCrlDistributionPointUris()
		if profile.GetUseCaDefinedCdp() {
			raws = issuer.GetCrlDistributionPointUris()
		}
		cdps, err := renderURIs(ctx, raws, ca, parent, serial, partitionID)
		if err != nil {
			return x509Err.Base().Wrapf(err, "render CRL distribution points")
		}
		template.CRLDistributionPoints = cdps
	}

	if profile.GetUseDeltaCrlDistributionPoints() {
		raws := profile.GetDeltaCrlDistributionPointUris()
		if profile.GetUseCaDefinedDeltaCdp() {
			raws = issuer.GetDeltaCrlDistributionPointUris()
		}
		cdps, err := renderURIs(ctx, raws, ca, parent, serial, partitionID)
		if err != nil {
			return x509Err.Base().Wrapf(err, "render delta CRL distribution points")
		}
		for i := range cdps {
			cdps[i] += "&freshest=true"
		}
		if ext, err := buildFreshestCRLExtension(cdps, profile.GetCrlDistributionPointsCritical()); err != nil {
			return err
		} else if ext != nil {
			template.ExtraExtensions = append(template.ExtraExtensions, *ext)
		}
	}

	if profile.GetUseAuthorityInformationAccess() {
		var ocsp []string
		var err error
		if profile.GetUseCaDefinedOcspUri() {
			ocsp, err = renderURIs(ctx, issuer.GetOcspUris(), ca, parent, serial, partitionID)
		} else {
			ocsp, err = renderURIs(ctx, profile.GetOcspUris(), ca, parent, serial, partitionID)
		}
		if err != nil {
			return x509Err.Base().Wrapf(err, "render OCSP URIs")
		}
		template.OCSPServer = ocsp

		raws := profile.GetIssuerUris()
		if profile.GetUseCaDefinedIssuerUri() {
			raws = issuer.GetIssuerUris()
		}
		issuerURIs, err := aia.RenderAllIssuerUris(ctx, raws, ca, parent, issuerCert.GetIdUUID())
		if err != nil {
			return x509Err.Base().Wrapf(err, "render issuer URIs")
		}
		template.IssuingCertificateURL = issuerURIs
	}

	if profile.GetOcspNoCheck() {
		template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{Id: oids.OidCARepoLocation, Critical: false, Value: nil})
	}

	return nil
}
