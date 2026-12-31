package x509

import (
	"context"
	"crypto/rand"
	"time"

	stdx509 "github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/oids"
	certificatev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	"github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
)

func (p *Provider) CreateLinkCertificate(ctx context.Context, req *certificateauthority.CreateLinkCertificateRequest) (*certificatev1.Certificate, error) {
	if req == nil || req.CertificateAuthority == nil || req.CertificateProfile == nil || req.NewCertificate == nil || req.PreviousCertificate == nil || req.Signer == nil {
		return nil, x509Err.Errorf(ctx, "x509 authority, profile, new certificate, previous certificate, and signer are required")
	}
	if err := p.ValidateCertificateAuthority(ctx, req.CertificateAuthority); err != nil {
		return nil, err
	}
	if err := p.ValidateCertificateProfile(ctx, req.CertificateProfile); err != nil {
		return nil, err
	}

	profileCfg, err := unmarshalCertificateProfileConfig(req.CertificateProfile.GetProviderConfig())
	if err != nil {
		return nil, err
	}

	if len(req.NewCertificate.GetCertificateChain()) == 0 || len(req.PreviousCertificate.GetCertificateChain()) == 0 {
		return nil, x509Err.Errorf(ctx, "x509 new and previous certificate chains are required")
	}
	newCert, err := parseCertificateArtifact(req.NewCertificate.GetCertificateChain()[0])
	if err != nil {
		return nil, err
	}
	oldCert, err := parseCertificateArtifact(req.PreviousCertificate.GetCertificateChain()[0])
	if err != nil {
		return nil, err
	}

	if !newCert.IsCA || !oldCert.IsCA {
		return nil, x509Err.Errorf(ctx, "x509 link certificates require new and previous CA certificates")
	}
	if !samePublicKey(oldCert.PublicKey, req.Signer.Public()) {
		return nil, x509Err.Errorf(ctx, "x509 link certificate signer does not match previous certificate public key")
	}
	if req.AlternativeSigner != nil && !samePublicKey(oldCert.AlternativePublicKey, req.AlternativeSigner.Public()) {
		return nil, x509Err.Errorf(ctx, "x509 link certificate alternative signer does not match previous alternative public key")
	}

	notBefore, notAfter, err := linkValidity(newCert, oldCert)
	if err != nil {
		return nil, x509Err.Wrapf(ctx, err, "x509 link certificate validity")
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	issuerConfig, err := unmarshalAuthorityConfig(req.CertificateAuthority.GetProviderConfig())
	if err != nil {
		return nil, err
	}
	sigAlgo, err := resolveSignatureAlgorithm(profileSignatureAlgorithm(profileCfg, issuerConfig), req.Signer)
	if err != nil {
		return nil, err
	}

	template := &stdx509.Certificate{
		SerialNumber:                serial,
		NotBefore:                   notBefore,
		NotAfter:                    notAfter,
		Subject:                     newCert.Subject,
		PublicKey:                   newCert.PublicKey,
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLen:                  newCert.MaxPathLen,
		MaxPathLenZero:              newCert.MaxPathLenZero,
		SignatureAlgorithm:          sigAlgo,
		SubjectKeyId:                newCert.SubjectKeyId,
		AuthorityKeyId:              oldCert.SubjectKeyId,
		KeyUsage:                    newCert.KeyUsage,
		ExtKeyUsage:                 newCert.ExtKeyUsage,
		UnknownExtKeyUsage:          newCert.UnknownExtKeyUsage,
		DNSNames:                    newCert.DNSNames,
		EmailAddresses:              newCert.EmailAddresses,
		IPAddresses:                 newCert.IPAddresses,
		URIs:                        newCert.URIs,
		PermittedDNSDomains:         newCert.PermittedDNSDomains,
		ExcludedDNSDomains:          newCert.ExcludedDNSDomains,
		PermittedIPRanges:           newCert.PermittedIPRanges,
		ExcludedIPRanges:            newCert.ExcludedIPRanges,
		PermittedEmailAddresses:     newCert.PermittedEmailAddresses,
		ExcludedEmailAddresses:      newCert.ExcludedEmailAddresses,
		PermittedURIDomains:         newCert.PermittedURIDomains,
		ExcludedURIDomains:          newCert.ExcludedURIDomains,
		PermittedDNSDomainsCritical: newCert.PermittedDNSDomainsCritical,
		AlternativePublicKey:        newCert.AlternativePublicKey,
	}

	// Copy the original extension to retain qualifiers and criticality.
	for _, extension := range newCert.Extensions {
		if extension.Id.Equal(oids.OidCertificatePolicies) {
			template.ExtraExtensions = append(template.ExtraExtensions, extension)
			break
		}
	}

	if template.KeyUsage == 0 {
		template.KeyUsage = stdx509.KeyUsageCertSign
	}
	if template.SubjectKeyId == nil {
		ski, err := generateKeyID(newCert.PublicKey, profileCfg.GetSkiHashAlgorithm())
		if err != nil {
			return nil, err
		}
		template.SubjectKeyId = ski
	}
	if req.AlternativeSigner != nil {
		altAlgo, err := resolveSignatureAlgorithm(profileCfg.GetAlternativeSignatureAlgorithm(), req.AlternativeSigner)
		if err != nil {
			return nil, err
		}
		template.AlternativeSignatureAlgorithm = altAlgo
	}

	var der []byte
	if req.AlternativeSigner != nil {
		der, err = stdx509.CreateCertificateWithAltSigner(rand.Reader, template, oldCert, newCert.PublicKey, req.Signer, nil, req.AlternativeSigner)
	} else {
		der, err = stdx509.CreateCertificate(rand.Reader, template, oldCert, newCert.PublicKey, req.Signer)
	}
	if err != nil {
		return nil, x509Err.Wrapf(ctx, err, "issue x509 link certificate")
	}
	cert, err := stdx509.ParseCertificate(der)
	if err != nil {
		return nil, x509Err.Wrapf(ctx, err, "parse issued x509 link certificate")
	}

	chain := []*caPB.CertificateAuthorityArtifact{{Format: FormatCertificateDER, Data: der}}
	chain = append(chain, req.PreviousCertificate.GetCertificateChain()...)

	return certificateModel(cert, chain, nil, nil)
}

func linkValidity(newCert, oldCert *stdx509.Certificate) (time.Time, time.Time, error) {
	notBefore := newCert.NotBefore
	if oldCert.NotBefore.After(notBefore) {
		notBefore = oldCert.NotBefore
	}
	notAfter := newCert.NotAfter
	if oldCert.NotAfter.Before(notAfter) {
		notAfter = oldCert.NotAfter
	}
	if !notAfter.After(notBefore) {
		return time.Time{}, time.Time{}, x509Err.Base().Errorf("x509 link certificate validity does not overlap with previous certificate validity")
	}
	return notBefore, notAfter, nil
}
