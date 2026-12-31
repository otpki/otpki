package x509

import (
	"github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
)

// Artifact formats accepted or produced by the X.509 certificate authority provider.
const (
	FormatCertificateDER = "x509-der"
	FormatCertificatePEM = "x509-pem"
	FormatRequestDER     = "pkcs10-der"
	FormatRequestPEM     = "pkcs10-pem"
	FormatRequestCRMFDER = "crmf-der"
	FormatRequestCMCDER  = "cmc-der"
	FormatPKCS12         = "pkcs12"
	FormatCRLDER         = "x509-crl-der"
)

// Provider implements the X.509 certificate authority plugin.
type Provider struct {
	certExts CertificateExtensionStore
	ekus     ExtendedKeyUsageStore
}

var (
	_ certificateauthority.Provider                    = (*Provider)(nil)
	_ certificateauthority.BundleImporter              = (*Provider)(nil)
	_ certificateauthority.ServerKeygenRequestPreparer = (*Provider)(nil)
)

func NewProvider() (*Provider, error) { return &Provider{}, nil }

// SetStores injects the certificate extension and extended key usage stores
// used to resolve ID references at issuance time.
func (p *Provider) SetStores(certExts CertificateExtensionStore, ekus ExtendedKeyUsageStore) {
	p.certExts = certExts
	p.ekus = ekus
}

func (*Provider) ID() certificateauthority.ID { return ID }

func (*Provider) Capabilities() certificateauthority.Capabilities {
	return certificateauthority.Capabilities{
		CertificateFormats:    []string{FormatCertificateDER, FormatCertificatePEM},
		SigningRequestFormats: []string{FormatRequestDER, FormatRequestPEM, FormatRequestCRMFDER, FormatRequestCMCDER},
		BundleFormats:         []string{FormatPKCS12},
		RevocationListFormats: []string{FormatCRLDER},
		SelfSignedAuthorities: true,
		ManagedAuthorities:    true,
		ExternalAuthorities:   true,
		Renewal:               true,
		Rollover:              true,
		LinkCertificates:      true,
		AlternativeSignatures: true,
		RevocationLists:       true,
		DeltaRevocationLists:  true,
		Bundles:               true,
	}
}
