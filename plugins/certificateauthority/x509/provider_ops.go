package x509

import (
	"bytes"
	"context"
	"crypto/x509/pkix"

	"github.com/otpki/iogo/crypto/x509"

	certificatev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	"github.com/otpki/otpki/pkg/localhelpers"
	"github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"google.golang.org/protobuf/types/known/anypb"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func (p *Provider) InspectCertificate(ctx context.Context, req *certificateauthority.InspectCertificateRequest) (*certificatev1.Certificate, error) {
	if req == nil || len(req.CertificateChain) == 0 {
		return nil, x509Err.Errorf(ctx, "x509 certificate chain is required")
	}
	cert, err := parseCertificateArtifact(req.CertificateChain[0])
	if err != nil {
		return nil, err
	}
	return certificateModel(cert, req.CertificateChain, nil, nil)
}

func (p *Provider) ImportCertificateAuthority(ctx context.Context, req *certificateauthority.ImportCertificateAuthorityRequest) (*certificatev1.Certificate, error) {
	if req == nil || req.CertificateAuthority == nil {
		return nil, x509Err.Errorf(ctx, "x509 certificate authority is required")
	}
	if err := p.ValidateCertificateAuthority(ctx, req.CertificateAuthority); err != nil {
		return nil, err
	}
	if len(req.CertificateChain) == 0 {
		return nil, x509Err.Errorf(ctx, "x509 certificate chain is required")
	}
	cert, err := parseCertificateArtifact(req.CertificateChain[0])
	if err != nil {
		return nil, err
	}
	if !cert.IsCA {
		return nil, x509Err.Errorf(ctx, "x509 imported certificate is not a CA certificate")
	}
	if req.PublicKey != nil {
		want, err := x509.MarshalPKIXPublicKey(req.PublicKey)
		if err != nil {
			return nil, x509Err.Wrapf(ctx, err, "marshal supplied public key")
		}
		got, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
		if err != nil || !bytes.Equal(want, got) {
			return nil, x509Err.Errorf(ctx, "x509 certificate public key does not match supplied public key")
		}
	}
	return certificateModel(cert, req.CertificateChain, nil, req.AuthorityMetadata)
}

func (*Provider) ImportExternalCertificateAuthorityConfig(ctx context.Context, ca *certificateauthorityv1.CertificateAuthority, chain []*certificateauthorityv1.CertificateAuthorityArtifact) (*anypb.Any, error) {
	if ca == nil || len(chain) == 0 {
		return nil, x509Err.Errorf(ctx, "x509 certificate chain is required")
	}
	cert, err := parseCertificateArtifact(chain[0])
	if err != nil {
		return nil, err
	}
	return importedAuthorityConfig(ctx, ca.GetProviderConfig(), cert)
}

func (p *Provider) ImportCertificateAuthorityBundle(ctx context.Context, req *certificateauthority.ImportCertificateAuthorityBundleRequest) (*certificateauthority.ImportCertificateAuthorityBundleResult, error) {
	if req == nil || req.CertificateAuthority == nil {
		return nil, x509Err.Errorf(ctx, "x509 certificate authority is required")
	}
	// The certificate authority is validated after import, once the bundle
	// contents (key material, provider config) are known. The certificate's
	// subject supplies provider config the request may not carry.
	if req.Format != FormatPKCS12 {
		return nil, x509Err.Errorf(ctx, "unsupported x509 bundle format %q", req.Format)
	}
	key, cert, issuers, err := pkcs12.DecodeChain(req.Data, req.Password)
	if err != nil {
		return nil, x509Err.Wrapf(ctx, err, "decode PKCS#12 bundle")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, x509Err.Wrapf(ctx, err, "marshal PKCS#8 private key")
	}
	convertedCert, err := x509.CertificateFromStdX509(cert)
	if err != nil {
		return nil, x509Err.Wrapf(ctx, err, "convert x509 certificate")
	}
	chain := make([]*certificateauthorityv1.CertificateAuthorityArtifact, 0, 1+len(issuers))
	chain = append(chain, &certificateauthorityv1.CertificateAuthorityArtifact{Format: FormatCertificateDER, Data: cert.Raw})
	for _, issuer := range issuers {
		chain = append(chain, &certificateauthorityv1.CertificateAuthorityArtifact{Format: FormatCertificateDER, Data: issuer.Raw})
	}
	providerConfig, err := importedAuthorityConfig(ctx, req.CertificateAuthority.GetProviderConfig(), convertedCert)
	if err != nil {
		return nil, err
	}
	return &certificateauthority.ImportCertificateAuthorityBundleResult{
		KeyFormat: "pkcs8-der", KeyMaterial: keyDER, CertificateChain: chain, ProviderConfig: providerConfig,
	}, nil
}

// importedAuthorityConfig builds the authority config for a bundle import.
// Subject DN and SAN attributes come from the imported certificate; fields
// already set on the request's provider config take precedence.
func importedAuthorityConfig(ctx context.Context, supplied *anypb.Any, cert *x509.Certificate) (*anypb.Any, error) {
	cfg := &x509v1.AuthorityConfig{}
	if supplied != nil {
		if err := supplied.UnmarshalTo(cfg); err != nil {
			return nil, x509Err.Wrapf(ctx, err, "x509 provider config has type %q", supplied.GetTypeUrl())
		}
	}
	if len(cfg.GetSubjectDnAttributes()) == 0 {
		names := make([]pkix.AttributeTypeAndValue, 0, len(cert.Subject.Names)+len(cert.Subject.ExtraNames))
		names = append(names, cert.Subject.Names...)
		names = append(names, cert.Subject.ExtraNames...)
		cfg.SubjectDnAttributes = localhelpers.GetSubjectDNFromPkixNames(names)
	}
	if len(cfg.GetSubjectAlternativeNameAttributes()) == 0 {
		cfg.SubjectAlternativeNameAttributes = localhelpers.GetSANFromExtensions(cert.Extensions)
	}
	packed, err := anypb.New(cfg)
	if err != nil {
		return nil, x509Err.Wrapf(ctx, err, "pack x509 provider config")
	}
	return packed, nil
}
