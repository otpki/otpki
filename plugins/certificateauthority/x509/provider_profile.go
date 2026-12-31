package x509

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"regexp"
	"slices"

	stdx509 "github.com/otpki/iogo/crypto/x509"

	"golang.org/x/crypto/cryptobyte"

	"github.com/otpki/otpki-pkg/oids"
	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	"github.com/otpki/otpki/pkg/converters"
	"github.com/otpki/otpki/pkg/localhelpers"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"google.golang.org/protobuf/proto"
)

type dnAttrKey struct {
	AttributeType x509pb.SubjectDNAttrType
	Oid           string
}

func toDNAttrKey(attrType x509pb.SubjectDNAttrType, oid string) dnAttrKey {
	if attrType == x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_OID {
		return dnAttrKey{AttributeType: attrType, Oid: oid}
	}
	return dnAttrKey{AttributeType: attrType}
}

type sanAttrKey struct {
	AttributeType x509pb.SANAttrType
	Oid           string
}

func toSANAttrKey(attrType x509pb.SANAttrType, oid string) sanAttrKey {
	if attrType == x509pb.SANAttrType_SAN_ATTR_TYPE_OID {
		return sanAttrKey{AttributeType: attrType, Oid: oid}
	}
	return sanAttrKey{AttributeType: attrType}
}

func applyEndEntityProfile(entityCfg *x509v1.EndEntityConfig, profileCfg *x509v1.EndEntityProfileConfig) (*x509v1.EndEntityConfig, error) {
	if entityCfg == nil {
		entityCfg = &x509v1.EndEntityConfig{}
	}
	if profileCfg == nil {
		return entityCfg, nil
	}

	merged := proto.CloneOf(entityCfg)

	// Subject DN attributes.
	subjectDn, err := applySubjectDnProfileSlots(merged.GetSubjectDnAttributes(), profileCfg.GetSubjectDnAttributes())
	if err != nil {
		return nil, err
	}
	merged.SubjectDnAttributes = subjectDn

	// Subject alternative name attributes.
	san, err := applySubjectAltNameProfileSlots(merged.GetSubjectAlternativeNameAttributes(), profileCfg.GetSubjectAlternativeNameAttributes())
	if err != nil {
		return nil, err
	}
	merged.SubjectAlternativeNameAttributes = san

	// Name constraints.
	if !profileCfg.GetUseNameConstraintsPermitted() {
		merged.PermittedDnsDomains = nil
		merged.PermittedIpRanges = nil
		merged.PermittedEmailAddresses = nil
		merged.PermittedUriDomains = nil
	} else if profileCfg.GetNameConstraintsPermittedRequired() &&
		len(merged.GetPermittedDnsDomains()) == 0 && len(merged.GetPermittedIpRanges()) == 0 &&
		len(merged.GetPermittedEmailAddresses()) == 0 && len(merged.GetPermittedUriDomains()) == 0 {
		return nil, x509Err.Base().Errorf("permitted name constraints are required by the end entity profile")
	}
	if !profileCfg.GetUseNameConstraintsExcluded() {
		merged.ExcludedDnsDomains = nil
		merged.ExcludedIpRanges = nil
		merged.ExcludedEmailAddresses = nil
		merged.ExcludedUriDomains = nil
	} else if profileCfg.GetNameConstraintsExcludedRequired() &&
		len(merged.GetExcludedDnsDomains()) == 0 && len(merged.GetExcludedIpRanges()) == 0 &&
		len(merged.GetExcludedEmailAddresses()) == 0 && len(merged.GetExcludedUriDomains()) == 0 {
		return nil, x509Err.Base().Errorf("excluded name constraints are required by the end entity profile")
	}

	// Custom certificate extensions.
	if !profileCfg.GetUseCustomCertificateExts() {
		merged.CustomCertificateExtIds = nil
	}

	return merged, nil
}

// ApplyEndEntityProfileConfig applies the X.509 profile's DN and SAN slots to
// an end entity config. Protocols use this before persisting CSR-provided
// identity data so the stored EE matches the identity that will be issued.
func ApplyEndEntityProfileConfig(entityCfg *x509v1.EndEntityConfig, profileCfg *x509v1.EndEntityProfileConfig) (*x509v1.EndEntityConfig, error) {
	return applyEndEntityProfile(entityCfg, profileCfg)
}

func EndEntityIdentityFromSigningRequest(artifact *certificateauthorityv1.CertificateAuthorityArtifact) ([]*x509pb.SubjectDNAttribute, []*x509pb.SANAttribute, error) {
	var csr *stdx509.CertificateRequest
	var err error
	switch artifact.GetFormat() {
	case FormatRequestCRMFDER:
		msgs, requests, parseErr := parseCRMFRequestArtifact(artifact)
		if parseErr != nil {
			return nil, nil, parseErr
		}
		if len(requests) != 1 {
			return nil, nil, x509Err.Base().Errorf("x509 certificate issuance requires exactly one CRMF request, got %d", len(requests))
		}
		csr = requests[0]
		if err := verifyCRMFRequestPOP(msgs); err != nil {
			return nil, nil, err
		}
	case FormatRequestCMCDER:
		cmcReq, requests, parseErr := parseCMCRequestArtifact(artifact)
		if parseErr != nil {
			return nil, nil, parseErr
		}
		if len(requests) != 1 {
			return nil, nil, x509Err.Base().Errorf("x509 certificate issuance requires exactly one CMC certification request, got %d", len(requests))
		}
		csr = requests[0]
		if err := verifyCMCRequestPOP(cmcReq); err != nil {
			return nil, nil, err
		}
		if cmcReq.Requests[0].Kind == 0 {
			if err := csr.CheckSignature(); err != nil {
				return nil, nil, x509Err.Base().Wrap(err)
			}
			if err := validateAlternativeCertificateRequest(csr); err != nil {
				return nil, nil, err
			}
		}
	default:
		csr, err = parseRequestArtifact(artifact)
		if err != nil {
			return nil, nil, err
		}
		if err := csr.CheckSignature(); err != nil {
			return nil, nil, x509Err.Base().Wrap(err)
		}
		if err := validateAlternativeCertificateRequest(csr); err != nil {
			return nil, nil, err
		}
	}
	return csrSubjectAttributes(csr), csrSANAttributes(csr), nil
}

func applySubjectDnProfileSlots(attrs []*x509pb.SubjectDNAttribute, slots []*x509v1.EndEntityProfileSubjectDNAttribute) ([]*x509pb.SubjectDNAttribute, error) {
	if len(slots) == 0 {
		// No slots configured means the profile does not constrain subject DN
		// attributes; pass the entity's attributes through untouched.
		return attrs, nil
	}

	valuesByKey := make(map[dnAttrKey][]*x509pb.SubjectDNAttribute)
	for _, attr := range attrs {
		if attr == nil || attr.GetAttributeValue() == "" {
			continue
		}
		key := toDNAttrKey(attr.GetAttributeType(), attr.GetOid())
		valuesByKey[key] = append(valuesByKey[key], attr)
	}

	// Reserve fixed values so they are not consumed by modifiable slots.
	for _, slot := range slots {
		if slot == nil || slot.GetModifiable() || slot.GetAttributeValue() == "" {
			continue
		}
		key := toDNAttrKey(slot.GetAttributeType(), slot.GetOid())
		values := valuesByKey[key]
		for i, attr := range values {
			if attr != nil && attr.GetAttributeValue() == slot.GetAttributeValue() {
				values = append(values[:i], values[i+1:]...)
				valuesByKey[key] = values
				break
			}
		}
	}

	result := make([]*x509pb.SubjectDNAttribute, 0, len(slots)+len(attrs))
	for _, slot := range slots {
		if slot == nil {
			continue
		}
		key := toDNAttrKey(slot.GetAttributeType(), slot.GetOid())
		var attr *x509pb.SubjectDNAttribute
		if values := valuesByKey[key]; slot.GetModifiable() && len(values) > 0 {
			attr = proto.CloneOf(values[0])
			valuesByKey[key] = values[1:]
		}
		if attr == nil {
			attr = &x509pb.SubjectDNAttribute{
				AttributeType:  slot.GetAttributeType(),
				AttributeValue: slot.GetAttributeValue(),
				Oid:            slot.GetOid(),
			}
		} else if !slot.GetModifiable() || attr.GetAttributeValue() == "" {
			attr.AttributeValue = slot.GetAttributeValue()
		}

		if attr.GetAttributeType() == x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_OID {
			if !slot.GetModifiable() || attr.GetOid() == "" {
				attr.Oid = slot.GetOid()
			}
			if _, err := converters.StringToOID(attr.GetOid()); err != nil {
				return nil, x509Err.Base().Wrapf(err, "subject DN attribute %s has invalid OID %q", attr.GetAttributeType(), attr.GetOid())
			}
		} else {
			attr.Oid = ""
		}

		if attr.GetAttributeValue() == "" {
			if slot.GetRequired() {
				return nil, x509Err.Base().Errorf("subject DN attribute %s is required by the end entity profile", slot.GetAttributeType())
			}
			continue
		}
		if slot.GetValidation() && slot.GetRegex() != "" {
			isMatch, err := regexp.MatchString(slot.GetRegex(), attr.GetAttributeValue())
			if err != nil {
				return nil, x509Err.Base().Wrapf(err, "validating subject DN attribute %s", attr.GetAttributeType())
			}
			if !isMatch {
				return nil, x509Err.Base().Errorf("subject DN attribute %s does not match the requested format", attr.GetAttributeType())
			}
		}
		result = append(result, attr)
	}
	if err := validateSubjectDNProfileSlotOverflow(valuesByKey, slots); err != nil {
		return nil, err
	}
	return result, nil
}

func applySubjectAltNameProfileSlots(attrs []*x509pb.SANAttribute, slots []*x509v1.EndEntityProfileSANAttribute) ([]*x509pb.SANAttribute, error) {
	if len(slots) == 0 {
		// No slots configured means the profile does not constrain SAN
		// attributes; pass the entity's attributes through untouched.
		return attrs, nil
	}

	valuesByKey := make(map[sanAttrKey][]*x509pb.SANAttribute)
	for _, attr := range attrs {
		if attr == nil || attr.GetAttributeValue() == "" {
			continue
		}
		key := toSANAttrKey(attr.GetAttributeType(), attr.GetOid())
		valuesByKey[key] = append(valuesByKey[key], attr)
	}

	for _, slot := range slots {
		if slot == nil || slot.GetModifiable() || slot.GetAttributeValue() == "" {
			continue
		}
		key := toSANAttrKey(slot.GetAttributeType(), slot.GetOid())
		values := valuesByKey[key]
		for i, attr := range values {
			if attr != nil && attr.GetAttributeValue() == slot.GetAttributeValue() {
				values = append(values[:i], values[i+1:]...)
				valuesByKey[key] = values
				break
			}
		}
	}

	result := make([]*x509pb.SANAttribute, 0, len(slots)+len(attrs))
	for _, slot := range slots {
		if slot == nil {
			continue
		}
		key := toSANAttrKey(slot.GetAttributeType(), slot.GetOid())
		var attr *x509pb.SANAttribute
		if values := valuesByKey[key]; slot.GetModifiable() && len(values) > 0 {
			attr = proto.CloneOf(values[0])
			valuesByKey[key] = values[1:]
		}
		if attr == nil {
			attr = &x509pb.SANAttribute{
				AttributeType:  slot.GetAttributeType(),
				AttributeValue: slot.GetAttributeValue(),
				Oid:            slot.GetOid(),
			}
		} else if !slot.GetModifiable() || attr.GetAttributeValue() == "" {
			attr.AttributeValue = slot.GetAttributeValue()
		}

		if attr.GetAttributeType() == x509pb.SANAttrType_SAN_ATTR_TYPE_OID {
			if !slot.GetModifiable() || attr.GetOid() == "" {
				attr.Oid = slot.GetOid()
			}
			if _, err := converters.StringToOID(attr.GetOid()); err != nil {
				return nil, x509Err.Base().Wrapf(err, "SAN attribute %s has invalid OID %q", attr.GetAttributeType(), attr.GetOid())
			}
		} else {
			attr.Oid = ""
		}

		if attr.GetAttributeValue() == "" {
			if slot.GetRequired() {
				return nil, x509Err.Base().Errorf("SAN attribute %s is required by the end entity profile", slot.GetAttributeType())
			}
			continue
		}
		if slot.GetValidation() && slot.GetRegex() != "" {
			isMatch, err := regexp.MatchString(slot.GetRegex(), attr.GetAttributeValue())
			if err != nil {
				return nil, x509Err.Base().Wrapf(err, "validating SAN attribute %s", attr.GetAttributeType())
			}
			if !isMatch {
				return nil, x509Err.Base().Errorf("SAN attribute %s does not match the requested format", attr.GetAttributeType())
			}
		}
		result = append(result, attr)
	}
	if err := validateSANProfileSlotOverflow(valuesByKey, slots); err != nil {
		return nil, err
	}
	return result, nil
}

func validateSubjectDNProfileSlotOverflow(valuesByKey map[dnAttrKey][]*x509pb.SubjectDNAttribute, slots []*x509v1.EndEntityProfileSubjectDNAttribute) error {
	for key, values := range valuesByKey {
		if len(values) == 0 || hasNonModifiableSubjectDNProfileSlot(slots, key) {
			continue
		}
		if hasSubjectDNProfileSlot(slots, key) {
			return x509Err.Base().Errorf("too many subject DN attributes of type %s for the end entity profile", key.AttributeType)
		}
	}
	return nil
}

func validateSANProfileSlotOverflow(valuesByKey map[sanAttrKey][]*x509pb.SANAttribute, slots []*x509v1.EndEntityProfileSANAttribute) error {
	for key, values := range valuesByKey {
		if len(values) == 0 || hasNonModifiableSANProfileSlot(slots, key) {
			continue
		}
		if hasSANProfileSlot(slots, key) {
			return x509Err.Base().Errorf("too many SAN attributes of type %s for the end entity profile", key.AttributeType)
		}
	}
	return nil
}

func hasSubjectDNProfileSlot(slots []*x509v1.EndEntityProfileSubjectDNAttribute, key dnAttrKey) bool {
	for _, slot := range slots {
		if slot != nil && toDNAttrKey(slot.GetAttributeType(), slot.GetOid()) == key {
			return true
		}
	}
	return false
}

func hasNonModifiableSubjectDNProfileSlot(slots []*x509v1.EndEntityProfileSubjectDNAttribute, key dnAttrKey) bool {
	for _, slot := range slots {
		if slot != nil && !slot.GetModifiable() && toDNAttrKey(slot.GetAttributeType(), slot.GetOid()) == key {
			return true
		}
	}
	return false
}

func hasSANProfileSlot(slots []*x509v1.EndEntityProfileSANAttribute, key sanAttrKey) bool {
	for _, slot := range slots {
		if slot != nil && toSANAttrKey(slot.GetAttributeType(), slot.GetOid()) == key {
			return true
		}
	}
	return false
}

func hasNonModifiableSANProfileSlot(slots []*x509v1.EndEntityProfileSANAttribute, key sanAttrKey) bool {
	for _, slot := range slots {
		if slot != nil && !slot.GetModifiable() && toSANAttrKey(slot.GetAttributeType(), slot.GetOid()) == key {
			return true
		}
	}
	return false
}

func csrKeyUsage(csr *stdx509.CertificateRequest) (stdx509.KeyUsage, error) {
	for _, ext := range csr.Extensions {
		if ext.Id.Equal(oids.OidKeyUsage) {
			var usageBits asn1.BitString
			input := cryptobyte.String(ext.Value)
			if !input.ReadASN1BitString(&usageBits) {
				return 0, x509Err.Base().Errorf("invalid key usage extension in CSR")
			}
			var usage int
			for i := range 9 {
				if usageBits.At(i) != 0 {
					usage |= 1 << uint(i)
				}
			}
			return stdx509.KeyUsage(usage), nil
		}
	}
	return 0, nil
}

func builtInExtensionOIDs() map[string]bool {
	return map[string]bool{
		alternativePublicKeyOID.String():                          true,
		alternativeSignatureAlgorithmOID.String():                 true,
		alternativeSignatureValueOID.String():                     true,
		oids.OidKeyUsage.String():                                 true,
		oids.OidExtKeyUsage.String():                              true,
		oids.OidSubjectAltName.String():                           true,
		oids.OidIssuerAltName.String():                            true,
		asn1.ObjectIdentifier{2, 5, 29, 19}.String():              true, // basic constraints
		oids.OidNameConstraints.String():                          true,
		asn1.ObjectIdentifier{2, 5, 29, 14}.String():              true, // subject key identifier
		asn1.ObjectIdentifier{2, 5, 29, 35}.String():              true, // authority key identifier
		oids.OidCrlDistributionPoints.String():                    true,
		asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}.String(): true, // authority info access
		oids.OidFreshestCrl.String():                              true,
		oids.OidCertificatePolicies.String():                      true,
		oids.OidCARepoLocation.String():                           true,
	}
}

func CSRExtensionPermitted(oid asn1.ObjectIdentifier, profileCfg *x509v1.CertificateProfileConfig) bool {
	var permitted bool
	switch {
	case oid.Equal(oids.OidSubjectAltName):
		permitted = profileCfg.GetUseSubjectAlternativeName() && profileCfg.GetAllowCsrExtensionOverride()
	case oid.Equal(oids.OidKeyUsage):
		permitted = profileCfg.GetUseKeyUsage() && profileCfg.GetAllowCsrKeyUsageOverride()
	case oid.Equal(oids.OidExtKeyUsage):
		permitted = profileCfg.GetUseExtendedKeyUsage() && profileCfg.GetAllowCsrExtensionOverride()
	default:
		permitted = !builtInExtensionOIDs()[oid.String()] && profileCfg.GetAllowCsrExtensionOverride()
	}
	return permitted && csrOIDPermitted(oid, profileCfg)
}

func csrOIDPermitted(oid asn1.ObjectIdentifier, profileCfg *x509v1.CertificateProfileConfig) bool {
	return slices.Contains(profileCfg.GetOidList(), oid.String()) == profileCfg.GetOidListIsAllowlist()
}

func csrOverrideExtensions(csr *stdx509.CertificateRequest, profileCfg *x509v1.CertificateProfileConfig, skipOIDs map[string]bool) []pkix.Extension {
	if !profileCfg.GetAllowCsrExtensionOverride() {
		return nil
	}

	var result []pkix.Extension
	for _, ext := range csr.Extensions {
		oid := ext.Id.String()
		if skipOIDs[oid] {
			continue
		}
		if CSRExtensionPermitted(ext.Id, profileCfg) {
			result = append(result, ext)
		}
	}
	return result
}

func csrSubjectAttributes(csr *stdx509.CertificateRequest) []*x509pb.SubjectDNAttribute {
	return localhelpers.GetSubjectDNFromPkixNames(csr.Subject.Names)
}

func csrSANAttributes(csr *stdx509.CertificateRequest) []*x509pb.SANAttribute {
	return localhelpers.GetSANFromCertificateRequest(csr)
}

func csrExtKeyUsage(csr *stdx509.CertificateRequest) ([]stdx509.ExtKeyUsage, []asn1.ObjectIdentifier, error) {
	for _, ext := range csr.Extensions {
		if ext.Id.Equal(oids.OidExtKeyUsage) {
			var oids []asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(ext.Value, &oids); err != nil {
				return nil, nil, x509Err.Base().Wrapf(err, "parsing extended key usage extension")
			}
			var usages []stdx509.ExtKeyUsage
			var unknown []asn1.ObjectIdentifier
			for _, oid := range oids {
				if usage, ok := extKeyUsageFromOID(oid); ok {
					usages = append(usages, usage)
				} else {
					unknown = append(unknown, oid)
				}
			}
			return usages, unknown, nil
		}
	}
	return nil, nil, nil
}

func extKeyUsageFromOID(oid asn1.ObjectIdentifier) (stdx509.ExtKeyUsage, bool) {
	switch {
	case oid.Equal(oids.OidExtKeyUsageAny):
		return stdx509.ExtKeyUsageAny, true
	case oid.Equal(oids.OidExtKeyUsageServerAuth):
		return stdx509.ExtKeyUsageServerAuth, true
	case oid.Equal(oids.OidExtKeyUsageClientAuth):
		return stdx509.ExtKeyUsageClientAuth, true
	case oid.Equal(oids.OidExtKeyUsageCodeSigning):
		return stdx509.ExtKeyUsageCodeSigning, true
	case oid.Equal(oids.OidExtKeyUsageEmailProtection):
		return stdx509.ExtKeyUsageEmailProtection, true
	case oid.Equal(oids.OidExtKeyUsageIPSECEndSystem):
		return stdx509.ExtKeyUsageIPSECEndSystem, true
	case oid.Equal(oids.OidExtKeyUsageIPSECTunnel):
		return stdx509.ExtKeyUsageIPSECTunnel, true
	case oid.Equal(oids.OidExtKeyUsageIPSECUser):
		return stdx509.ExtKeyUsageIPSECUser, true
	case oid.Equal(oids.OidExtKeyUsageTimeStamping):
		return stdx509.ExtKeyUsageTimeStamping, true
	case oid.Equal(oids.OidExtKeyUsageOCSPSigning):
		return stdx509.ExtKeyUsageOCSPSigning, true
	case oid.Equal(oids.OidExtKeyUsageNetscapeServerGatedCrypto):
		return stdx509.ExtKeyUsageNetscapeServerGatedCrypto, true
	case oid.Equal(oids.OidExtKeyUsageMicrosoftServerGatedCrypto):
		return stdx509.ExtKeyUsageMicrosoftServerGatedCrypto, true
	case oid.Equal(oids.OidExtKeyUsageMicrosoftCommercialCodeSigning):
		return stdx509.ExtKeyUsageMicrosoftCommercialCodeSigning, true
	case oid.Equal(oids.OidExtKeyUsageMicrosoftKernelCodeSigning):
		return stdx509.ExtKeyUsageMicrosoftKernelCodeSigning, true
	default:
		return 0, false
	}
}
