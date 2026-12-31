package x509

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"

	stdx509 "github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/oids"
	certificatev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certificateprofilev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	"github.com/otpki/otpki/pkg/converters"
	"github.com/otpki/otpki/pkg/localhelpers"
	"github.com/otpki/otpki/pkg/partition"
	sdkissuance "github.com/otpki/otpki/pkg/sdk/issuance"
	"github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"github.com/otpki/otpki/plugins/certificateauthority/x509/cmc"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
)

func (p *Provider) IssueCertificate(ctx context.Context, req *certificateauthority.IssueCertificateRequest) (*certificatev1.Certificate, error) {
	if req == nil || req.CertificateAuthority == nil || req.CertificateProfile == nil || req.SigningRequest == nil || req.Signer == nil {
		return nil, x509Err.Errorf(ctx, "x509 issuer, profile, signing request, and signer are required")
	}
	if err := p.ValidateCertificateAuthority(ctx, req.CertificateAuthority); err != nil {
		return nil, err
	}
	if err := p.ValidateCertificateProfile(ctx, req.CertificateProfile); err != nil {
		return nil, err
	}
	if req.SubjectCertificateAuthority != nil {
		if err := p.ValidateCertificateAuthority(ctx, req.SubjectCertificateAuthority); err != nil {
			return nil, err
		}
	}
	var endProfileCfg *x509v1.EndEntityProfileConfig
	if req.EndEntityProfile != nil {
		if err := p.ValidateEndEntityProfile(ctx, req.EndEntityProfile); err != nil {
			return nil, err
		}
		var err error
		endProfileCfg, err = unmarshalEndEntityProfileConfig(req.EndEntityProfile.GetProviderConfig())
		if err != nil {
			return nil, err
		}
	}
	var csr *stdx509.CertificateRequest
	var cmcReq *cmc.Request
	var cmcTarget *cmc.TaggedRequest
	var err error
	switch req.SigningRequest.GetFormat() {
	case FormatRequestCRMFDER:
		msgs, requests, parseErr := parseCRMFRequestArtifact(req.SigningRequest)
		if parseErr != nil {
			return nil, parseErr
		}
		if len(requests) != 1 {
			return nil, x509Err.Errorf(ctx, "x509 certificate issuance requires exactly one CRMF request, got %d", len(requests))
		}
		csr = requests[0]
		if err := verifyCRMFRequestPOP(msgs); err != nil {
			return nil, err
		}
	case FormatRequestCMCDER:
		var requests []*stdx509.CertificateRequest
		var parseErr error
		cmcReq, requests, parseErr = parseCMCRequestArtifact(req.SigningRequest)
		if parseErr != nil {
			return nil, parseErr
		}
		if len(requests) != 1 {
			return nil, x509Err.Errorf(ctx, "x509 certificate issuance requires exactly one CMC certification request, got %d", len(requests))
		}
		csr = requests[0]
		cmcTarget = cmcReq.Requests[0]
		if err := verifyCMCRequestPOP(cmcReq); err != nil {
			return nil, err
		}
		if cmcTarget.Kind == 0 {
			if err := csr.CheckSignature(); err != nil {
				return nil, x509Err.Wrapf(ctx, err, "verify PKCS#10 signature")
			}
			if err := validateAlternativeCertificateRequest(csr); err != nil {
				return nil, x509Err.Wrapf(ctx, err, "verify PKCS#10 alternative signature")
			}
		}
	default:
		csr, err = parseRequestArtifact(req.SigningRequest)
	}
	if err != nil {
		return nil, err
	}
	if req.SigningRequest.GetFormat() == FormatRequestDER || req.SigningRequest.GetFormat() == FormatRequestPEM {
		if err := csr.CheckSignature(); err != nil {
			return nil, x509Err.Wrapf(ctx, err, "verify PKCS#10 signature")
		}
		if err := validateAlternativeCertificateRequest(csr); err != nil {
			return nil, x509Err.Wrapf(ctx, err, "verify PKCS#10 alternative signature")
		}
	}

	profileCfg, err := unmarshalCertificateProfileConfig(req.CertificateProfile.GetProviderConfig())
	if err != nil {
		return nil, err
	}
	if cmcReq != nil {
		if err := applyCMCRequestControls(cmcReq, cmcTarget, csr, profileCfg); err != nil {
			return nil, err
		}
	}
	if !allowedKeyType(csr.PublicKey, profileCfg.GetAvailableKeyTypes()) {
		return nil, x509Err.Errorf(ctx, "x509 request public key type is not allowed by the certificate profile")
	}
	issuerConfig, err := unmarshalAuthorityConfig(req.CertificateAuthority.GetProviderConfig())
	if err != nil {
		return nil, err
	}

	var signingParentCert *stdx509.Certificate
	var chain []*certificateauthorityv1.CertificateAuthorityArtifact
	if req.IssuerCertificate != nil {
		if len(req.IssuerCertificate.GetCertificateChain()) == 0 {
			return nil, x509Err.Errorf(ctx, "x509 issuer certificate chain is empty")
		}
		signingParentCert, err = parseCertificateArtifact(req.IssuerCertificate.GetCertificateChain()[0])
		if err != nil {
			return nil, err
		}
		chain = append(chain, req.IssuerCertificate.GetCertificateChain()...)
		if req.CertificateProfile.GetPurpose() == certificateprofilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA {
			return nil, x509Err.Errorf(ctx, "x509 root CA certificate must be self-signed")
		}
	} else {
		if req.CertificateProfile.GetPurpose() != certificateprofilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA {
			return nil, x509Err.Errorf(ctx, "x509 non-root certificate requires an issuer certificate")
		}
		if !samePublicKey(csr.PublicKey, req.Signer.Public()) {
			return nil, x509Err.Errorf(ctx, "x509 self-signed certificate signer does not match request public key")
		}
	}

	notBefore, notAfter, err := computeValidity(req.CertificateProfile, req.EndEntity, signingParentCert, req.NotBefore)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	if req.IssuanceMetadata != nil && req.IssuanceMetadata.GetPartitionIdentifier() == "" {
		if partID, err := partition.GeneratePartitionID(serial, partitionMode(issuerConfig.GetCrlPartitionMode()), issuerConfig.GetNumCrlPartitions(), partition.WithSigner(req.Signer)); err != nil {
			return nil, x509Err.Base().Wrapf(err, "generate x509 certificate partition id")
		} else if partID != "" {
			req.IssuanceMetadata.PartitionIdentifier = partID
		}
	}

	sigAlgo, err := resolveSignatureAlgorithm(profileSignatureAlgorithm(profileCfg, issuerConfig), req.Signer)
	if err != nil {
		return nil, err
	}

	isCA := req.CertificateProfile.GetPurpose() == certificateprofilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA ||
		req.CertificateProfile.GetPurpose() == certificateprofilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_SUB_CA

	template := &stdx509.Certificate{
		SerialNumber: serial, NotBefore: notBefore, NotAfter: notAfter,
		IsCA: isCA, BasicConstraintsValid: isCA || profileCfg.GetBasicConstraintsValid(), MaxPathLen: int(profileCfg.GetMaxPathLength()),
		MaxPathLenZero: isCA && profileCfg.GetMaxPathLengthZero(), SignatureAlgorithm: sigAlgo,
	}

	subjectCfg, sanCfg, err := subjectAndSANConfigs(req, profileCfg, csr, isCA)
	if err != nil {
		return nil, err
	}

	// Subject DN.
	subjectAttrs := toSubjectDNAttributes(subjectCfg)
	if len(subjectAttrs) == 0 && req.EndEntityProfile == nil {
		subjectAttrs = localhelpers.GetSubjectDNFromPkixNames(csr.Subject.Names)
	}
	prefix := profileCfg.GetCnPrefix()
	suffix := profileCfg.GetCnSuffix()
	var prefixPtr, suffixPtr *string
	if prefix != "" {
		prefixPtr = &prefix
	}
	if suffix != "" {
		suffixPtr = &suffix
	}
	template.Subject = localhelpers.SubjectDNAttributesToPKIX(subjectAttrs, prefixPtr, suffixPtr)

	// Subject alternative names.
	sanAttrs := toSANAttributes(sanCfg)
	if len(sanAttrs) == 0 && req.EndEntityProfile == nil && CSRExtensionPermitted(oids.OidSubjectAltName, profileCfg) {
		sanAttrs = localhelpers.GetSANFromCertificateRequest(csr)
	}
	var sanValue []byte
	if len(sanAttrs) > 0 {
		if !profileCfg.GetUseSubjectAlternativeName() {
			return nil, x509Err.Errorf(ctx, "x509 certificate profile does not allow subject alternative names")
		}
		sanExt, err := buildSubjectAltNameExtension(sanAttrs, profileCfg.GetSubjectAlternativeNameCritical())
		if err != nil {
			return nil, err
		}
		if sanExt != nil {
			sanValue = sanExt.Value
			template.ExtraExtensions = append(template.ExtraExtensions, *sanExt)
			// Clear the simple fields because the extension is built explicitly.
			template.DNSNames = nil
			template.IPAddresses = nil
			template.EmailAddresses = nil
			template.URIs = nil
		}
	}

	// Issuer alternative name.
	if profileCfg.GetUseIssuerAlternativeName() {
		ianExt := buildIssuerAltNameExtension(signingParentCert, sanValue, profileCfg.GetIssuerAlternativeNameCritical())
		if ianExt != nil {
			template.ExtraExtensions = append(template.ExtraExtensions, *ianExt)
		}
	}

	// Key usage.
	if profileCfg.GetUseKeyUsage() {
		usages := keyUsagesFromProto(profileCfg.GetKeyUsages())
		if isCA {
			usages |= stdx509.KeyUsageCertSign
		}
		if CSRExtensionPermitted(oids.OidKeyUsage, profileCfg) {
			csrKU, err := csrKeyUsage(csr)
			if err != nil {
				return nil, err
			}
			usages |= csrKU
		}
		if profileCfg.GetRemoveEncryptionUsageOnEccKeys() {
			if _, isRSA := csr.PublicKey.(*rsa.PublicKey); !isRSA {
				usages &^= stdx509.KeyUsageKeyEncipherment | stdx509.KeyUsageDataEncipherment
			}
		}
		if usages != 0 {
			kuExt, err := buildKeyUsageExtension(usages, profileCfg.GetKeyUsageCritical())
			if err != nil {
				return nil, err
			}
			template.ExtraExtensions = append(template.ExtraExtensions, kuExt)
		}
	}

	// Extended key usage.
	if profileCfg.GetUseExtendedKeyUsage() {
		extended, err := extKeyUsagesFromProto(profileCfg.GetExtendedKeyUsages())
		if err != nil {
			return nil, err
		}
		var csrUnknownEKUs []asn1.ObjectIdentifier
		if CSRExtensionPermitted(oids.OidExtKeyUsage, profileCfg) {
			var csrEKUs []stdx509.ExtKeyUsage
			csrEKUs, csrUnknownEKUs, err = csrExtKeyUsage(csr)
			if err != nil {
				return nil, err
			}
			extended = append(extended, csrEKUs...)
		}

		ekuIDs := uniqueStrings(profileCfg.GetCustomExtKeyUsageIds())
		resolvedEKUs, err := p.resolveExtendedKeyUsages(ctx, ekuIDs)
		if err != nil {
			return nil, err
		}
		if len(extended) > 0 || len(resolvedEKUs) > 0 || len(csrUnknownEKUs) > 0 {
			var customOIDs []asn1.ObjectIdentifier
			for _, eku := range resolvedEKUs {
				oid, err := converters.StringToOID(eku.GetOid())
				if err != nil {
					return nil, err
				}
				customOIDs = append(customOIDs, oid)
			}
			customOIDs = append(customOIDs, csrUnknownEKUs...)
			ekuExt, err := buildExtendedKeyUsageExtension(extended, customOIDs, profileCfg.GetExtendedKeyUsageCritical())
			if err != nil {
				return nil, err
			}
			template.ExtraExtensions = append(template.ExtraExtensions, ekuExt)
		}
	}

	signingParent := signingParentCert
	if signingParent == nil {
		signingParent = template
	}

	// Name constraints.
	if profileCfg.GetUseNameConstraints() {
		permitted, excluded := nameConstraintsFromAny(subjectCfg)
		applyNameConstraints(template, permitted, excluded, profileCfg.GetNameConstraintsCritical())
	}

	// Alternative public key.
	if csr.AlternativePublicKey != nil {
		if !allowedKeyType(csr.AlternativePublicKey, profileCfg.GetAvailableAlternativeKeyTypes()) {
			return nil, x509Err.Errorf(ctx, "x509 request alternative public key type is not allowed by the certificate profile")
		}
		altPublicKeyExtension, err := alternativePublicKeyExtension(csr.AlternativePublicKey)
		if err != nil {
			return nil, err
		}
		template.ExtraExtensions = append(template.ExtraExtensions, *altPublicKeyExtension)
	}
	template.PublicKey = csr.PublicKey

	// Subject key identifier.
	if profileCfg.GetIncludeSubjectKeyIdentifier() || isCA {
		ski, err := generateKeyID(template.PublicKey, profileCfg.GetSkiHashAlgorithm())
		if err != nil {
			return nil, err
		}
		template.SubjectKeyId = ski
	}

	// CDP and AIA.
	partitionID := ""
	if req.IssuanceMetadata != nil {
		partitionID = req.IssuanceMetadata.GetPartitionIdentifier()
	}
	if err := applyCDPAndAIA(ctx, template, profileCfg, issuerConfig, req.CertificateAuthority, signingParent, req.IssuerCertificate, partitionID); err != nil {
		return nil, err
	}

	// Authority key identifier.
	if !profileCfg.GetIncludeAuthorityKeyIdentifier() && signingParent != template {
		signingParent = shallowCopyCertificate(signingParent)
		signingParent.SubjectKeyId = nil
	}
	if profileCfg.GetIncludeAuthorityKeyIdentifier() || isCA {
		if signingParent == template {
			template.AuthorityKeyId = template.SubjectKeyId
		}
	}

	policies, err := certificatePoliciesExtension(profileCfg)
	if err != nil {
		return nil, x509Err.Base().Wrapf(err, "invalid certificate policies")
	}
	if policies != nil {
		template.ExtraExtensions = append(template.ExtraExtensions, *policies)
	}

	// Custom certificate extensions.
	csrExts := csrOverrideExtensions(csr, profileCfg, builtInExtensionOIDs())
	extIDs := certificateExtensionIDs(subjectCfg, profileCfg, endProfileCfg)
	if len(extIDs) > 0 {
		resolved, err := p.resolveCertificateExtensions(ctx, extIDs)
		if err != nil {
			return nil, err
		}
		customExts, err := buildCustomExtensions(resolved, csrExts, nil)
		if err != nil {
			return nil, err
		}
		for _, ext := range customExts {
			if policies != nil && ext.Id.Equal(oids.OidCertificatePolicies) {
				return nil, x509Err.Base().Errorf("configured certificate policies conflict with a custom certificate policies extension")
			}
			template.ExtraExtensions = append(template.ExtraExtensions, ext)
		}
	}

	for _, ext := range csrExts {
		if !extensionPresent(template.ExtraExtensions, ext.Id) {
			template.ExtraExtensions = append(template.ExtraExtensions, ext)
		}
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
		der, err = stdx509.CreateCertificateWithAltSigner(rand.Reader, template, signingParent, csr.PublicKey, req.Signer, nil, req.AlternativeSigner)
	} else {
		der, err = stdx509.CreateCertificate(rand.Reader, template, signingParent, csr.PublicKey, req.Signer)
	}
	if err != nil {
		return nil, x509Err.Wrapf(ctx, err, "issue x509 certificate")
	}
	cert, err := stdx509.ParseCertificate(der)
	if err != nil {
		return nil, x509Err.Wrapf(ctx, err, "parse issued x509 certificate")
	}
	chain = append([]*certificateauthorityv1.CertificateAuthorityArtifact{{Format: FormatCertificateDER, Data: der}}, chain...)
	return certificateModel(cert, chain, req.IssuanceMetadata, req.AuthorityMetadata)
}

func subjectAndSANConfigs(req *certificateauthority.IssueCertificateRequest, profileCfg *x509v1.CertificateProfileConfig, csr *stdx509.CertificateRequest, isCA bool) (subject, san any, err error) {
	if isCA {
		if req.SubjectCertificateAuthority != nil {
			cfg, err := unmarshalAuthorityConfig(req.SubjectCertificateAuthority.GetProviderConfig())
			if err != nil {
				return nil, nil, err
			}
			return cfg, cfg, nil
		}
		cfg, err := unmarshalAuthorityConfig(req.CertificateAuthority.GetProviderConfig())
		if err != nil {
			return nil, nil, err
		}
		return cfg, cfg, nil
	}
	if req.EndEntity != nil {
		cfg, err := unmarshalEndEntityConfig(req.EndEntity.GetProviderConfig())
		if err != nil {
			return nil, nil, err
		}

		if profileCfg.GetAllowCsrSubjectDnOverride() && len(csr.Subject.Names) > 0 {
			cfg.SubjectDnAttributes = csrSubjectAttributes(csr)
		}
		if CSRExtensionPermitted(oids.OidSubjectAltName, profileCfg) && len(localhelpers.GetSANFromCertificateRequest(csr)) > 0 {
			cfg.SubjectAlternativeNameAttributes = csrSANAttributes(csr)
		}

		if req.EndEntityProfile != nil {
			profCfg, err := unmarshalEndEntityProfileConfig(req.EndEntityProfile.GetProviderConfig())
			if err != nil {
				return nil, nil, err
			}
			if req.EndEntityProfile.GetIdUUID() == sdkissuance.EmptyEndEntityProfileID && len(cfg.GetSubjectDnAttributes()) == 0 && len(csr.Subject.Names) > 0 {
				cfg.SubjectDnAttributes = csrSubjectAttributes(csr)
			}
			if req.EndEntityProfile.GetIdUUID() == sdkissuance.EmptyEndEntityProfileID && profileCfg.GetUseSubjectAlternativeName() && csrOIDPermitted(oids.OidSubjectAltName, profileCfg) && len(cfg.GetSubjectAlternativeNameAttributes()) == 0 {
				cfg.SubjectAlternativeNameAttributes = csrSANAttributes(csr)
			}
			merged, err := applyEndEntityProfile(cfg, profCfg)
			if err != nil {
				return nil, nil, err
			}
			if len(profCfg.GetSubjectDnAttributes()) == 0 && !profileCfg.GetAllowCsrSubjectDnOverride() && req.EndEntityProfile.GetIdUUID() != sdkissuance.EmptyEndEntityProfileID {
				merged.SubjectDnAttributes = nil
			}
			if len(profCfg.GetSubjectAlternativeNameAttributes()) == 0 && !CSRExtensionPermitted(oids.OidSubjectAltName, profileCfg) && req.EndEntityProfile.GetIdUUID() != sdkissuance.EmptyEndEntityProfileID {
				merged.SubjectAlternativeNameAttributes = nil
			}
			cfg = merged
		}
		return cfg, cfg, nil
	}
	return nil, nil, nil
}

func certificateExtensionIDs(subjectCfg any, profileCfg *x509v1.CertificateProfileConfig, endProfileCfg *x509v1.EndEntityProfileConfig) []string {
	ids := append([]string(nil), profileCfg.GetCustomCertificateExtIds()...)
	switch c := subjectCfg.(type) {
	case *x509v1.AuthorityConfig:
		ids = append(ids, c.GetCustomCertificateExtIds()...)
	case *x509v1.EndEntityConfig:
		if endProfileCfg == nil || endProfileCfg.GetUseCustomCertificateExts() {
			ids = append(ids, c.GetCustomCertificateExtIds()...)
		}
	}
	return uniqueStrings(ids)
}

func nameConstraintsFromAny(cfg any) (permitted, excluded nameConstraints) {
	switch c := cfg.(type) {
	case *x509v1.AuthorityConfig:
		return nameConstraintsFromAuthority(c)
	case *x509v1.EndEntityConfig:
		return nameConstraintsFromEntity(c)
	default:
		return nameConstraints{}, nameConstraints{}
	}
}

func shallowCopyCertificate(cert *stdx509.Certificate) *stdx509.Certificate {
	certificateCopy := *cert
	return &certificateCopy
}
