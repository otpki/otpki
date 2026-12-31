package x509

import (
	stdx509 "crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net/url"
	"unicode/utf8"

	"github.com/otpki/otpki-pkg/oids"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
)

// RFC 5280, Section 4.2.1.4.
type policyInformation struct {
	OID        asn1.RawValue     // x509.OID supports larger arcs than asn1.ObjectIdentifier.
	Qualifiers []policyQualifier `asn1:"optional"`
}

type policyQualifier struct {
	OID   asn1.ObjectIdentifier
	Value asn1.RawValue
}

type policyUserNotice struct {
	Reference    policyNoticeReference `asn1:"optional"`
	ExplicitText string                `asn1:"optional,utf8"`
}

type policyNoticeReference struct {
	Organization  string `asn1:"utf8"`
	NoticeNumbers []int64
}

func certificatePoliciesExtension(config *x509v1.CertificateProfileConfig) (*pkix.Extension, error) {
	input := config.GetCertificatePolicies()
	if len(input) == 0 {
		return nil, nil
	}

	seen := make(map[string]bool, len(input))
	policies := make([]policyInformation, 0, len(input))
	for _, entry := range input {
		oid, err := stdx509.ParseOID(entry.GetOid())
		if err != nil {
			return nil, fmt.Errorf("invalid certificate policy OID %q: %w", entry.GetOid(), err)
		}
		oidBytes, err := oid.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("encode certificate policy OID %s: %w", oid, err)
		}
		if seen[string(oidBytes)] {
			return nil, fmt.Errorf("duplicate certificate policy OID %s", oid)
		}
		seen[string(oidBytes)] = true

		policy := policyInformation{OID: asn1.RawValue{Tag: asn1.TagOID, Bytes: oidBytes}}
		for _, uri := range entry.GetCpsUris() {
			der, err := marshalPolicyCPS(uri)
			if err != nil {
				return nil, fmt.Errorf("policy %s CPS URI %q: %w", oid, uri, err)
			}
			policy.Qualifiers = append(policy.Qualifiers, policyQualifier{OID: oids.OidPolicyQualifierCPS, Value: asn1.RawValue{FullBytes: der}})
		}
		for _, notice := range entry.GetUserNotices() {
			der, err := marshalPolicyUserNotice(notice)
			if err != nil {
				return nil, fmt.Errorf("policy %s user notice: %w", oid, err)
			}
			policy.Qualifiers = append(policy.Qualifiers, policyQualifier{OID: oids.OidPolicyQualifierUserNotice, Value: asn1.RawValue{FullBytes: der}})
		}
		policies = append(policies, policy)
	}

	der, err := asn1.Marshal(policies)
	if err != nil {
		return nil, fmt.Errorf("encode certificate policies: %w", err)
	}
	return &pkix.Extension{Id: oids.OidCertificatePolicies, Critical: config.GetCertificatePoliciesCritical(), Value: der}, nil
}

func marshalPolicyCPS(uri string) ([]byte, error) {
	u, err := url.Parse(uri)
	if err != nil || !u.IsAbs() {
		return nil, errors.New("CPS URI must be an absolute URI")
	}
	return asn1.MarshalWithParams(uri, "ia5")
}

func marshalPolicyUserNotice(input *x509v1.PolicyUserNotice) ([]byte, error) {
	notice := policyUserNotice{ExplicitText: input.GetExplicitText()}
	ref := input.GetNoticeReference()
	if ref == nil && notice.ExplicitText == "" {
		return nil, errors.New("empty policy user notice")
	}
	if ref != nil {
		if !validPolicyDisplayText(ref.GetOrganization()) {
			return nil, errors.New("notice reference organization must contain 1 to 200 UTF-8 characters")
		}
		notice.Reference = policyNoticeReference{Organization: ref.GetOrganization(), NoticeNumbers: ref.GetNoticeNumbers()}
	}
	if notice.ExplicitText != "" && !validPolicyDisplayText(notice.ExplicitText) {
		return nil, errors.New("explicit notice text must contain 1 to 200 UTF-8 characters")
	}
	return asn1.Marshal(notice)
}

func validPolicyDisplayText(value string) bool {
	return value != "" && utf8.ValidString(value) && utf8.RuneCountInString(value) <= 200
}
