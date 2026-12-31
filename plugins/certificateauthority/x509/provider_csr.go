package x509

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"

	"github.com/otpki/iogo/crypto/x509"

	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certificateprofilev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	"github.com/otpki/otpki/pkg/converters"
	"github.com/otpki/otpki/pkg/localhelpers"
	"github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
)

func (p *Provider) CreateSigningRequest(ctx context.Context, req *certificateauthority.CreateSigningRequestRequest) (*certificateauthorityv1.CertificateAuthorityArtifact, error) {
	if req == nil || req.CertificateAuthority == nil || req.CertificateProfile == nil || req.Signer == nil {
		return nil, x509Err.Errorf(ctx, "x509 certificate authority, profile, and signer are required")
	}
	if err := p.ValidateCertificateAuthority(ctx, req.CertificateAuthority); err != nil {
		return nil, err
	}
	if err := p.ValidateCertificateProfile(ctx, req.CertificateProfile); err != nil {
		return nil, err
	}

	caConfig, err := unmarshalAuthorityConfig(req.CertificateAuthority.GetProviderConfig())
	if err != nil {
		return nil, err
	}
	profileConfig, err := unmarshalCertificateProfileConfig(req.CertificateProfile.GetProviderConfig())
	if err != nil {
		return nil, err
	}

	subject := localhelpers.SubjectDNAttributesToPKIX(toSubjectDNAttributes(caConfig), nil, nil)
	sanAttrs := toSANAttributes(caConfig)

	sigAlgo, err := resolveSignatureAlgorithm(caConfig.GetSignatureAlgorithm(), req.Signer)
	if err != nil {
		return nil, err
	}

	template := &x509.CertificateRequest{
		Subject:            subject,
		SignatureAlgorithm: sigAlgo,
	}

	if len(sanAttrs) > 0 {
		sanExt, err := buildSubjectAltNameExtension(sanAttrs, false)
		if err != nil {
			return nil, err
		}
		if sanExt != nil {
			template.ExtraExtensions = append(template.ExtraExtensions, *sanExt)
		}
	}

	isCA := req.CertificateProfile.GetPurpose() == certificateprofilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA ||
		req.CertificateProfile.GetPurpose() == certificateprofilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_SUB_CA

	// Key usage.
	if profileConfig.GetUseKeyUsage() {
		usages := keyUsagesFromProto(profileConfig.GetKeyUsages())
		if isCA {
			usages |= x509.KeyUsageCertSign
		}
		if profileConfig.GetRemoveEncryptionUsageOnEccKeys() {
			if _, isRSA := req.Signer.Public().(*rsa.PublicKey); !isRSA {
				usages &^= x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment
			}
		}
		if usages != 0 {
			kuExt, err := buildKeyUsageExtension(usages, profileConfig.GetKeyUsageCritical())
			if err != nil {
				return nil, err
			}
			template.ExtraExtensions = append(template.ExtraExtensions, kuExt)
		}
	}

	// Extended key usage.
	if profileConfig.GetUseExtendedKeyUsage() {
		extended, err := extKeyUsagesFromProto(profileConfig.GetExtendedKeyUsages())
		if err != nil {
			return nil, err
		}
		ekuIDs := uniqueStrings(profileConfig.GetCustomExtKeyUsageIds())
		resolvedEKUs, err := p.resolveExtendedKeyUsages(ctx, ekuIDs)
		if err != nil {
			return nil, err
		}
		var customOIDs []asn1.ObjectIdentifier
		for _, eku := range resolvedEKUs {
			oid, err := converters.StringToOID(eku.GetOid())
			if err != nil {
				return nil, err
			}
			customOIDs = append(customOIDs, oid)
		}
		if len(extended) > 0 || len(customOIDs) > 0 {
			ekuExt, err := buildExtendedKeyUsageExtension(extended, customOIDs, profileConfig.GetExtendedKeyUsageCritical())
			if err != nil {
				return nil, err
			}
			template.ExtraExtensions = append(template.ExtraExtensions, ekuExt)
		}
	}

	// Add name constraints to the CSR as an extension.
	permitted, excluded := nameConstraintsFromAuthority(caConfig)
	if len(permitted.dns) > 0 || len(permitted.ip) > 0 || len(permitted.email) > 0 || len(permitted.uri) > 0 ||
		len(excluded.dns) > 0 || len(excluded.ip) > 0 || len(excluded.email) > 0 || len(excluded.uri) > 0 {
		ncExt, err := buildNameConstraintExtension(permitted, excluded, false)
		if err != nil {
			return nil, err
		}
		if ncExt != nil {
			template.ExtraExtensions = append(template.ExtraExtensions, *ncExt)
		}
	}

	var der []byte
	if req.AlternativeSigner != nil {
		altSigAlgo, resolveErr := resolveSignatureAlgorithm(caConfig.GetAlternativeSignatureAlgorithm(), req.AlternativeSigner)
		if resolveErr != nil {
			return nil, resolveErr
		}
		template.AlternativeSignatureAlgorithm = altSigAlgo
		der, err = x509.CreateCertificateRequestWithAltSigner(rand.Reader, template, req.Signer, req.AlternativeSigner)
	} else {
		der, err = x509.CreateCertificateRequest(rand.Reader, template, req.Signer)
	}
	if err != nil {
		return nil, x509Err.Wrapf(ctx, err, "create x509 signing request")
	}
	return &certificateauthorityv1.CertificateAuthorityArtifact{Format: FormatRequestDER, Data: der}, nil
}
