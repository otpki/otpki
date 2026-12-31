package x509

import (
	"context"
	"crypto"

	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/helpers"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
)

var _ sdk.PublicKeyFingerprinter = (*Provider)(nil)

func (*Provider) PublicKeyFingerprint(ctx context.Context, artifact *caPB.CertificateAuthorityArtifact) (string, error) {
	var key crypto.PublicKey
	switch artifact.GetFormat() {
	case FormatCertificateDER, FormatCertificatePEM:
		cert, err := parseCertificateArtifact(artifact)
		if err != nil {
			return "", err
		}
		key = cert.PublicKey
	case FormatRequestCRMFDER, FormatRequestCMCDER:
		var requests []*x509.CertificateRequest
		var err error
		if artifact.GetFormat() == FormatRequestCRMFDER {
			_, requests, err = parseCRMFRequestArtifact(artifact)
		} else {
			_, requests, err = parseCMCRequestArtifact(artifact)
		}
		if err != nil {
			return "", err
		}
		if len(requests) != 1 {
			return "", x509Err.Errorf(ctx, "public key fingerprint requires exactly one signing request")
		}
		key = requests[0].PublicKey
	default:
		csr, err := parseRequestArtifact(artifact)
		if err != nil {
			return "", err
		}
		key = csr.PublicKey
	}
	return helpers.GenerateFingerprint(key)
}
