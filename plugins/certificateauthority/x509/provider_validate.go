package x509

import (
	"context"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/otpki/otpki-pkg/tmpl"
	"github.com/otpki/otpki-pkg/uris"
	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certificateprofilev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	endentityv1 "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	endentityprofilev1 "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	keyv1 "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	"github.com/otpki/otpki/pkg/converters"
	"github.com/otpki/otpki/pkg/localhelpers"
	"github.com/otpki/otpki/pkg/partition"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

var (
	crlNumberPattern      = regexp.MustCompile(`^[1-9][0-9]{0,47}$`)
	keyPartitionIDPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

var uriTemplateSampleData = map[string]string{
	"CertificateAuthorityId":   "00000000-0000-0000-0000-000000000000",
	"CertificateAuthorityName": "Test CA",
	"CertificateAuthorityKey":  "00000000-0000-0000-0000-000000000000",
	"IssuerCN":                 "Test CA",
	"IssuerDN":                 "CN=Test CA",
	"Serial":                   "123456789",
	"PartitionId":              "1",
	"VSpath":                   "/vs",
}

var issuerURITemplateSampleData = map[string]string{
	"CertificateAuthorityName": uriTemplateSampleData["CertificateAuthorityName"],
	"IssuerCN":                 uriTemplateSampleData["IssuerCN"],
	"IssuerDN":                 uriTemplateSampleData["IssuerDN"],
	"Serial":                   uriTemplateSampleData["Serial"],
	"VSpath":                   uriTemplateSampleData["VSpath"],
	"CertificateId":            "00000000-0000-0000-0000-000000000000",
}

func validateURITemplate(raw string, data map[string]string) error {
	if raw != strings.TrimSpace(raw) {
		return x509Err.Base().Errorf("x509 URI %q has leading or trailing whitespace", raw)
	}
	raw = strings.ReplaceAll(raw, "{{.BaseURL}}", "https://example.test")
	rendered, err := tmpl.RenderAll(data, []string{raw})
	if err != nil {
		return x509Err.Base().Wrapf(err, "x509 URI template %q", raw)
	}
	normalized, err := uris.Normalize(rendered[0])
	if err != nil {
		return x509Err.Base().Wrapf(err, "x509 URI %q", rendered[0])
	}
	u, err := url.Parse(normalized)
	if err != nil || !u.IsAbs() || ((u.Scheme == "http" || u.Scheme == "https") && u.Host == "") {
		return x509Err.Base().Errorf("x509 URI %q must be absolute and HTTP(S) URIs must have a host", rendered[0])
	}
	return nil
}

func validateRevocationURIs(crl, delta, ocsp, issuer []string) error {
	for _, group := range []struct {
		name string
		uris []string
		data map[string]string
	}{
		{"CRL distribution point", crl, uriTemplateSampleData},
		{"delta CRL distribution point", delta, uriTemplateSampleData},
		{"OCSP", ocsp, uriTemplateSampleData},
		{"issuer", issuer, issuerURITemplateSampleData},
	} {
		for _, raw := range group.uris {
			if err := validateURITemplate(raw, group.data); err != nil {
				return x509Err.Base().Wrapf(err, "invalid %s URI", group.name)
			}
		}
	}
	return nil
}

func validateProviderConfig(value *anypb.Any, target proto.Message) error {
	if value == nil {
		return x509Err.Base().Errorf("x509 provider config is required")
	}
	if err := value.UnmarshalTo(target); err != nil {
		return x509Err.Base().Wrapf(err, "x509 provider config has type %q", value.GetTypeUrl())
	}
	return nil
}

func (p *Provider) ValidateCertificateAuthority(ctx context.Context, value *certificateauthorityv1.CertificateAuthority) error {
	cfg := &x509v1.AuthorityConfig{}
	if err := validateProviderConfig(value.GetProviderConfig(), cfg); err != nil {
		return x509Err.Wrapf(ctx, err, "x509 certificate authority")
	}

	if len(cfg.GetSubjectDnAttributes()) == 0 {
		return x509Err.Errorf(ctx, "x509 certificate authority subject is required")
	}
	_ = localhelpers.SubjectDNAttributesToPKIX(cfg.GetSubjectDnAttributes(), nil, nil)
	for _, attr := range cfg.GetSubjectDnAttributes() {
		if err := validateSubjectDNAttribute(attr); err != nil {
			return x509Err.Wrapf(ctx, err, "x509 certificate authority subject DN attribute")
		}
	}

	if err := validateSANAttributes(cfg.GetSubjectAlternativeNameAttributes()); err != nil {
		return x509Err.Wrapf(ctx, err, "x509 certificate authority SAN")
	}

	if err := validateRevocationURIs(cfg.GetCrlDistributionPointUris(), cfg.GetDeltaCrlDistributionPointUris(), cfg.GetOcspUris(), cfg.GetIssuerUris()); err != nil {
		return x509Err.Wrapf(ctx, err, "x509 certificate authority")
	}

	if err := validateIPRanges(append(cfg.GetPermittedIpRanges(), cfg.GetExcludedIpRanges()...)); err != nil {
		return x509Err.Wrapf(ctx, err, "x509 certificate authority name constraints")
	}

	if cfg.GetSignatureAlgorithm() != x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED {
		if _, err := signatureAlgorithmFromProto(cfg.GetSignatureAlgorithm()); err != nil {
			return x509Err.Wrapf(ctx, err, "x509 certificate authority signature algorithm")
		}
	}
	if cfg.GetAlternativeSignatureAlgorithm() != x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED {
		if _, err := signatureAlgorithmFromProto(cfg.GetAlternativeSignatureAlgorithm()); err != nil {
			return x509Err.Wrapf(ctx, err, "x509 certificate authority alternative signature algorithm")
		}
	}

	if cfg.GetCrlValidityPeriod() != nil && cfg.GetCrlValidityPeriod().AsDuration() <= 0 {
		return x509Err.Errorf(ctx, "x509 certificate authority CRL validity period must be positive")
	}
	if cfg.GetDeltaCrlValidityPeriod() != nil && cfg.GetDeltaCrlValidityPeriod().AsDuration() <= 0 {
		return x509Err.Errorf(ctx, "x509 certificate authority delta CRL validity period must be positive")
	}
	if overlap := cfg.GetCrlOverlapPeriod(); overlap != nil {
		if err := overlap.CheckValid(); err != nil {
			return x509Err.Wrapf(ctx, err, "x509 certificate authority CRL overlap period")
		}
		if overlap.AsDuration() < 0 {
			return x509Err.Errorf(ctx, "x509 certificate authority CRL overlap period must not be negative")
		}
		if cfg.GetCrlValidityPeriod() != nil && overlap.AsDuration() >= cfg.GetCrlValidityPeriod().AsDuration() {
			return x509Err.Errorf(ctx, "x509 certificate authority CRL overlap must be shorter than the CRL validity period")
		}
	}
	if cfg.GetIncludeCrlIssuingDistributionPoint() && len(cfg.GetCrlDistributionPointUris()) == 0 {
		return x509Err.Errorf(ctx, "issuing distribution point requires at least one CRL distribution point URI")
	}

	if cfg.GetNumCrlPartitions() < 0 {
		return x509Err.Errorf(ctx, "x509 certificate authority number of CRL partitions must not be negative")
	}
	for id, initial := range cfg.GetInitialCrlNumbers() {
		if !crlNumberPattern.MatchString(initial) {
			return x509Err.Errorf(ctx, "initial CRL number for partition %q must be a positive decimal number of at most 20 ASN.1 octets", id)
		}
		number, _ := new(big.Int).SetString(initial, 10)
		if number.BitLen() > 159 {
			return x509Err.Errorf(ctx, "initial CRL number for partition %q exceeds 20 ASN.1 octets", id)
		}
		switch partitionMode(cfg.GetCrlPartitionMode()) {
		case partition.ModeFixed:
			index, err := strconv.ParseInt(id, 10, 64)
			if err != nil || index < 1 || index > cfg.GetNumCrlPartitions() || id != strconv.FormatInt(index, 10) {
				return x509Err.Errorf(ctx, "initial CRL number has invalid fixed partition ID %q", id)
			}
		case partition.ModeKey:
			if !keyPartitionIDPattern.MatchString(id) {
				return x509Err.Errorf(ctx, "initial CRL number has invalid MS-compatible partition ID %q", id)
			}
		default:
			if id != "" {
				return x509Err.Errorf(ctx, "initial CRL number for an unpartitioned CA must use the empty partition ID")
			}
		}
	}

	return nil
}

func (p *Provider) ValidateCertificateProfile(ctx context.Context, value *certificateprofilev1.CertificateProfile) error {
	cfg := &x509v1.CertificateProfileConfig{}
	if err := validateProviderConfig(value.GetProviderConfig(), cfg); err != nil {
		return x509Err.Wrapf(ctx, err, "x509 certificate profile")
	}
	if value.GetPurpose() == certificateprofilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_UNSPECIFIED {
		return x509Err.Errorf(ctx, "x509 certificate profile purpose is required")
	}
	if cfg.GetMaxPathLength() < -1 {
		return x509Err.Errorf(ctx, "x509 certificate profile max path length must be -1 or greater")
	}
	if cfg.GetMaxPathLengthZero() && cfg.GetMaxPathLength() != 0 {
		return x509Err.Errorf(ctx, "x509 certificate profile max_path_length_zero requires max_path_length of 0")
	}
	for _, keyType := range append(cfg.GetAvailableKeyTypes(), cfg.GetAvailableAlternativeKeyTypes()...) {
		if keyType == keyv1.KeyType_KEY_TYPE_UNSPECIFIED || keyv1.KeyType_name[int32(keyType)] == "" {
			return x509Err.Errorf(ctx, "x509 certificate profile has an invalid allowed key type %d", keyType)
		}
	}

	if _, err := signatureAlgorithmFromProto(cfg.GetSignatureAlgorithm()); err != nil {
		return x509Err.Wrapf(ctx, err, "x509 certificate profile signature algorithm")
	}
	if cfg.GetAlternativeSignatureAlgorithm() != x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED {
		if _, err := signatureAlgorithmFromProto(cfg.GetAlternativeSignatureAlgorithm()); err != nil {
			return x509Err.Wrapf(ctx, err, "x509 certificate profile alternative signature algorithm")
		}
	}

	if slices.Contains(cfg.GetKeyUsages(), x509pb.KeyUsage_KEY_USAGE_UNSPECIFIED) {
		return x509Err.Errorf(ctx, "x509 certificate profile key usage must be specified")
	}
	for _, usage := range cfg.GetExtendedKeyUsages() {
		if _, err := extKeyUsageFromProto(usage); err != nil {
			return err
		}
	}

	if len(cfg.GetOidList()) > 0 {
		for _, oid := range cfg.GetOidList() {
			if _, err := converters.StringToOID(oid); err != nil {
				return x509Err.Wrapf(ctx, err, "x509 certificate profile OID list entry %q", oid)
			}
		}
	}

	if _, err := certificatePoliciesExtension(cfg); err != nil {
		return x509Err.Wrapf(ctx, err, "x509 certificate profile policies")
	}
	if err := validateRevocationURIs(cfg.GetCrlDistributionPointUris(), cfg.GetDeltaCrlDistributionPointUris(), cfg.GetOcspUris(), cfg.GetIssuerUris()); err != nil {
		return x509Err.Wrapf(ctx, err, "x509 certificate profile")
	}

	if _, _, err := computeValidity(value, nil, nil, nil); err != nil {
		return err
	}
	return nil
}

func (p *Provider) ValidateEndEntityProfile(ctx context.Context, value *endentityprofilev1.EndEntityProfile) error {
	cfg := &x509v1.EndEntityProfileConfig{}
	if err := validateProviderConfig(value.GetProviderConfig(), cfg); err != nil {
		return x509Err.Wrapf(ctx, err, "x509 end entity profile")
	}
	for _, attr := range cfg.GetSubjectDnAttributes() {
		if err := validateProfileSubjectDNAttribute(attr); err != nil {
			return x509Err.Wrapf(ctx, err, "x509 end entity profile subject DN attribute")
		}
	}
	for _, attr := range cfg.GetSubjectAlternativeNameAttributes() {
		if err := validateProfileSANAttribute(attr); err != nil {
			return x509Err.Wrapf(ctx, err, "x509 end entity profile SAN attribute")
		}
	}
	return nil
}

func (p *Provider) ValidateEndEntity(ctx context.Context, value *endentityv1.EndEntity) error {
	// An end entity may legitimately carry no provider config: all
	// EndEntityConfig fields are optional, and profile defaults are merged in
	// at issuance/validation time.
	cfg, err := unmarshalEndEntityConfig(value.GetProviderConfig())
	if err != nil {
		return x509Err.Wrapf(ctx, err, "x509 end entity")
	}
	if len(cfg.GetSubjectDnAttributes()) > 0 {
		_ = localhelpers.SubjectDNAttributesToPKIX(cfg.GetSubjectDnAttributes(), nil, nil)
		for _, attr := range cfg.GetSubjectDnAttributes() {
			if err := validateSubjectDNAttribute(attr); err != nil {
				return x509Err.Wrapf(ctx, err, "x509 end entity subject DN attribute")
			}
		}
	}
	if err := validateSANAttributes(cfg.GetSubjectAlternativeNameAttributes()); err != nil {
		return x509Err.Wrapf(ctx, err, "x509 end entity SAN")
	}
	if err := validateIPRanges(append(cfg.GetPermittedIpRanges(), cfg.GetExcludedIpRanges()...)); err != nil {
		return x509Err.Wrapf(ctx, err, "x509 end entity name constraints")
	}
	return nil
}
