package x509

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	stdx509 "github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/oids"
	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	endentityprofilev1 "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestApplyEndEntityProfileSubjectSlots(t *testing.T) {
	profile := &x509v1.EndEntityProfileConfig{
		SubjectDnAttributes: []*x509v1.EndEntityProfileSubjectDNAttribute{
			{
				AttributeType:  x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COUNTRY,
				AttributeValue: "US",
				Modifiable:     true,
				Required:       true,
			},
			{
				AttributeType:  x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
				AttributeValue: "default",
				Modifiable:     true,
				Required:       true,
			},
			{
				AttributeType:  x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATION,
				AttributeValue: "FixedOrg",
				Modifiable:     false,
			},
		},
	}

	entity := &x509v1.EndEntityConfig{
		SubjectDnAttributes: []*x509pb.SubjectDNAttribute{
			{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COUNTRY, AttributeValue: "CA"},
			{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME, AttributeValue: "entity-cn"},
			{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATION, AttributeValue: "OverrideOrg"},
		},
	}

	merged, err := applyEndEntityProfile(entity, profile)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.GetSubjectDnAttributes()) != 3 {
		t.Fatalf("expected 3 subject DN attributes, got %d", len(merged.GetSubjectDnAttributes()))
	}
	if merged.GetSubjectDnAttributes()[0].GetAttributeValue() != "CA" {
		t.Fatalf("expected modifiable country CA, got %q", merged.GetSubjectDnAttributes()[0].GetAttributeValue())
	}
	if merged.GetSubjectDnAttributes()[1].GetAttributeValue() != "entity-cn" {
		t.Fatalf("expected modifiable CN from entity, got %q", merged.GetSubjectDnAttributes()[1].GetAttributeValue())
	}
	if merged.GetSubjectDnAttributes()[2].GetAttributeValue() != "FixedOrg" {
		t.Fatalf("expected non-modifiable organization to remain profile default, got %q", merged.GetSubjectDnAttributes()[2].GetAttributeValue())
	}
}

func TestApplyEndEntityProfileRequiredSlot(t *testing.T) {
	profile := &x509v1.EndEntityProfileConfig{
		SubjectDnAttributes: []*x509v1.EndEntityProfileSubjectDNAttribute{
			{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME, Required: true},
		},
	}
	entity := &x509v1.EndEntityConfig{}
	if _, err := applyEndEntityProfile(entity, profile); err == nil {
		t.Fatal("expected required CN error")
	}
}

func TestApplyEndEntityProfileVariadicDNAndSANSlots(t *testing.T) {
	profile := &x509v1.EndEntityProfileConfig{
		SubjectDnAttributes: []*x509v1.EndEntityProfileSubjectDNAttribute{
			{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATIONAL_UNIT, Modifiable: true},
			{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATIONAL_UNIT, Modifiable: true},
		},
		SubjectAlternativeNameAttributes: []*x509v1.EndEntityProfileSANAttribute{
			{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, Modifiable: true},
			{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, Modifiable: true},
		},
	}
	entity := &x509v1.EndEntityConfig{
		SubjectDnAttributes: []*x509pb.SubjectDNAttribute{
			{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATIONAL_UNIT, AttributeValue: "one"},
			{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATIONAL_UNIT, AttributeValue: "two"},
		},
		SubjectAlternativeNameAttributes: []*x509pb.SANAttribute{
			{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, AttributeValue: "one.example.test"},
			{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, AttributeValue: "two.example.test"},
		},
	}

	merged, err := applyEndEntityProfile(entity, profile)
	if err != nil {
		t.Fatal(err)
	}
	if got := merged.GetSubjectDnAttributes(); len(got) != 2 || got[0].GetAttributeValue() != "one" || got[1].GetAttributeValue() != "two" {
		t.Fatalf("DN slots = %v, want first two requested values", got)
	}
	if got := merged.GetSubjectAlternativeNameAttributes(); len(got) != 2 || got[0].GetAttributeValue() != "one.example.test" || got[1].GetAttributeValue() != "two.example.test" {
		t.Fatalf("SAN slots = %v, want first two requested values", got)
	}
}

func TestApplyEndEntityProfileDropsUnslottedAttributes(t *testing.T) {
	profile := &x509v1.EndEntityProfileConfig{
		SubjectDnAttributes: []*x509v1.EndEntityProfileSubjectDNAttribute{{
			AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
			Modifiable:    true,
		}},
		SubjectAlternativeNameAttributes: []*x509v1.EndEntityProfileSANAttribute{{
			AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME,
			Modifiable:    true,
		}},
	}
	entity := &x509v1.EndEntityConfig{
		SubjectDnAttributes: []*x509pb.SubjectDNAttribute{
			{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME, AttributeValue: "service.example.test"},
			{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATION, AttributeValue: "ISS"},
		},
		SubjectAlternativeNameAttributes: []*x509pb.SANAttribute{
			{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, AttributeValue: "service.example.test"},
			{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_URI, AttributeValue: "spiffe://example.test/service"},
		},
	}

	merged, err := applyEndEntityProfile(entity, profile)
	if err != nil {
		t.Fatal(err)
	}
	if got := merged.GetSubjectDnAttributes(); len(got) != 1 || got[0].GetAttributeValue() != "service.example.test" {
		t.Fatalf("DN attributes = %v, want only slotted common name", got)
	}
	if got := merged.GetSubjectAlternativeNameAttributes(); len(got) != 1 || got[0].GetAttributeValue() != "service.example.test" {
		t.Fatalf("SAN attributes = %v, want only slotted DNS name", got)
	}
}

func TestApplyEndEntityProfileRejectsOverflow(t *testing.T) {
	profile := &x509v1.EndEntityProfileConfig{SubjectAlternativeNameAttributes: []*x509v1.EndEntityProfileSANAttribute{
		{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, Modifiable: true},
		{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, Modifiable: true},
	}}
	entity := &x509v1.EndEntityConfig{SubjectAlternativeNameAttributes: []*x509pb.SANAttribute{
		{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, AttributeValue: "one.example.test"},
		{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, AttributeValue: "two.example.test"},
		{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, AttributeValue: "three.example.test"},
	}}

	if _, err := applyEndEntityProfile(entity, profile); err == nil {
		t.Fatal("expected DNS SAN overflow to be rejected")
	}
}

func TestApplyEndEntityProfileExpandedSANSlots(t *testing.T) {
	entity := &x509v1.EndEntityConfig{SubjectAlternativeNameAttributes: []*x509pb.SANAttribute{
		{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, AttributeValue: "one.example.test"},
	}}
	profile := &x509v1.EndEntityProfileConfig{SubjectAlternativeNameAttributes: []*x509v1.EndEntityProfileSANAttribute{{
		AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, Modifiable: true,
	}}}

	merged, err := applyEndEntityProfile(entity, profile)
	if err != nil {
		t.Fatal(err)
	}
	if got := merged.GetSubjectAlternativeNameAttributes(); len(got) != 1 || got[0].GetAttributeValue() != "one.example.test" {
		t.Fatalf("initial SAN slots = %v, want first requested value", got)
	}
	profile.SubjectAlternativeNameAttributes = append(profile.SubjectAlternativeNameAttributes,
		&x509v1.EndEntityProfileSANAttribute{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, Modifiable: true},
		&x509v1.EndEntityProfileSANAttribute{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, Modifiable: true},
	)
	entity.SubjectAlternativeNameAttributes = append(entity.SubjectAlternativeNameAttributes,
		&x509pb.SANAttribute{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, AttributeValue: "two.example.test"},
	)
	merged, err = applyEndEntityProfile(entity, profile)
	if err != nil {
		t.Fatal(err)
	}
	if got := merged.GetSubjectAlternativeNameAttributes(); len(got) != 2 || got[1].GetAttributeValue() != "two.example.test" {
		t.Fatalf("sparse SAN slots = %v, want only the requested values", got)
	}
	entity.SubjectAlternativeNameAttributes = append(entity.SubjectAlternativeNameAttributes,
		&x509pb.SANAttribute{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, AttributeValue: "three.example.test"},
	)
	merged, err = applyEndEntityProfile(entity, profile)
	if err != nil {
		t.Fatal(err)
	}
	if got := merged.GetSubjectAlternativeNameAttributes(); len(got) != 3 || got[2].GetAttributeValue() != "three.example.test" {
		t.Fatalf("expanded SAN slots = %v, want all requested values", got)
	}
}

func TestApplyEndEntityProfileOmitsEmptyOptionalSANSlots(t *testing.T) {
	profile := &x509v1.EndEntityProfileConfig{SubjectAlternativeNameAttributes: []*x509v1.EndEntityProfileSANAttribute{
		{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, Modifiable: true},
		{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_IP_ADDRESS, Modifiable: true},
	}}
	entity := &x509v1.EndEntityConfig{SubjectAlternativeNameAttributes: []*x509pb.SANAttribute{
		{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME},
		{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_IP_ADDRESS},
	}}

	merged, err := applyEndEntityProfile(entity, profile)
	if err != nil {
		t.Fatal(err)
	}
	if got := merged.GetSubjectAlternativeNameAttributes(); len(got) != 0 {
		t.Fatalf("empty optional SAN slots = %v, want none", got)
	}
}

func TestEndEntityIdentityFromSigningRequestPreservesRepeatedValues(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := stdx509.CreateCertificateRequest(rand.Reader, &stdx509.CertificateRequest{
		Subject:  pkix.Name{OrganizationalUnit: []string{"one", "two", "three"}},
		DNSNames: []string{"one.example.test", "two.example.test", "three.example.test"},
	}, signer)
	if err != nil {
		t.Fatal(err)
	}
	dn, san, err := EndEntityIdentityFromSigningRequest(&certificateauthorityv1.CertificateAuthorityArtifact{Format: FormatRequestDER, Data: der})
	if err != nil {
		t.Fatal(err)
	}
	if len(dn) != 3 || dn[2].GetAttributeValue() != "three" {
		t.Fatalf("CSR DN attributes = %v, want all organizational units", dn)
	}
	if len(san) != 3 || san[2].GetAttributeValue() != "three.example.test" {
		t.Fatalf("CSR SAN attributes = %v, want all DNS names", san)
	}
}

func TestApplyEndEntityProfileRegex(t *testing.T) {
	profile := &x509v1.EndEntityProfileConfig{
		SubjectDnAttributes: []*x509v1.EndEntityProfileSubjectDNAttribute{
			{
				AttributeType:  x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
				AttributeValue: "default",
				Modifiable:     true,
				Validation:     true,
				Regex:          "^[a-z]+$",
			},
		},
	}
	entity := &x509v1.EndEntityConfig{
		SubjectDnAttributes: []*x509pb.SubjectDNAttribute{
			{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME, AttributeValue: "UPPER"},
		},
	}
	if _, err := applyEndEntityProfile(entity, profile); err == nil {
		t.Fatal("expected regex validation error")
	}
}

func TestApplyEndEntityProfileNameConstraints(t *testing.T) {
	profile := &x509v1.EndEntityProfileConfig{
		UseNameConstraintsPermitted:      true,
		NameConstraintsPermittedRequired: true,
	}
	entity := &x509v1.EndEntityConfig{}
	if _, err := applyEndEntityProfile(entity, profile); err == nil {
		t.Fatal("expected required permitted name constraints error")
	}

	entity = &x509v1.EndEntityConfig{PermittedDnsDomains: []string{"example.com"}}
	merged, err := applyEndEntityProfile(entity, profile)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.GetPermittedDnsDomains()) != 1 {
		t.Fatal("expected permitted DNS domain preserved")
	}
}

func TestApplyEndEntityProfileCustomCertificateExtensions(t *testing.T) {
	entity := &x509v1.EndEntityConfig{CustomCertificateExtIds: []string{"entity-extension"}}

	merged, err := applyEndEntityProfile(entity, &x509v1.EndEntityProfileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.GetCustomCertificateExtIds()) != 0 {
		t.Fatalf("custom extensions = %v, want none when disabled", merged.GetCustomCertificateExtIds())
	}

	merged, err = applyEndEntityProfile(entity, &x509v1.EndEntityProfileConfig{UseCustomCertificateExts: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := merged.GetCustomCertificateExtIds(); len(got) != 1 || got[0] != "entity-extension" {
		t.Fatalf("custom extensions = %v, want entity extension when enabled", got)
	}
}

func TestCertificateExtensionIDs(t *testing.T) {
	profile := &x509v1.CertificateProfileConfig{CustomCertificateExtIds: []string{"profile-extension"}}
	entity := &x509v1.EndEntityConfig{CustomCertificateExtIds: []string{"entity-extension"}}

	got := certificateExtensionIDs(entity, profile, &x509v1.EndEntityProfileConfig{})
	if len(got) != 1 || got[0] != "profile-extension" {
		t.Fatalf("extension ids = %v, want only certificate profile extension", got)
	}

	got = certificateExtensionIDs(entity, profile, &x509v1.EndEntityProfileConfig{UseCustomCertificateExts: true})
	if len(got) != 2 || got[0] != "profile-extension" || got[1] != "entity-extension" {
		t.Fatalf("extension ids = %v, want certificate profile and entity extensions", got)
	}
}

func TestCsrKeyUsage(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &stdx509.CertificateRequest{
		Subject: pkix.Name{CommonName: "test"},
		ExtraExtensions: []pkix.Extension{
			{
				Id:    oids.OidKeyUsage,
				Value: []byte{0x03, 0x02, 0x02, 0x84}, // digitalSignature (bit 0), certSign (bit 5)
			},
		},
	}
	der, err := stdx509.CreateCertificateRequest(rand.Reader, template, signer)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := stdx509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	usage, err := csrKeyUsage(csr)
	if err != nil {
		t.Fatal(err)
	}
	want := stdx509.KeyUsageDigitalSignature | stdx509.KeyUsageCertSign
	if usage != want {
		t.Fatalf("expected key usage %v, got %v", want, usage)
	}
}

func TestCsrExtensionOverride(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	customOID := asn1.ObjectIdentifier{1, 2, 3, 4, 5}
	template := &stdx509.CertificateRequest{
		Subject: pkix.Name{CommonName: "test"},
		ExtraExtensions: []pkix.Extension{
			{Id: customOID, Value: []byte{1, 2, 3}},
			{Id: oids.OidKeyUsage, Value: []byte{0x03, 0x02, 0x05, 0x80}}, // should be skipped
		},
	}
	der, err := stdx509.CreateCertificateRequest(rand.Reader, template, signer)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := stdx509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	profile := &x509v1.CertificateProfileConfig{AllowCsrExtensionOverride: true, OidListIsAllowlist: true, OidList: []string{customOID.String()}}
	result := csrOverrideExtensions(csr, profile, builtInExtensionOIDs())
	if len(result) != 1 {
		t.Fatalf("expected 1 override extension, got %d", len(result))
	}
	if !result[0].Id.Equal(customOID) {
		t.Fatalf("expected custom OID extension, got %v", result[0].Id)
	}
}

func TestValidateEndEntityProfile(t *testing.T) {
	p := &Provider{}

	t.Run("valid profile", func(t *testing.T) {
		cfg := &x509v1.EndEntityProfileConfig{
			SubjectDnAttributes: []*x509v1.EndEntityProfileSubjectDNAttribute{
				{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME, Modifiable: true, Required: true},
			},
		}
		profile := &endentityprofilev1.EndEntityProfile{}
		if err := setProviderConfig(profile, cfg); err != nil {
			t.Fatal(err)
		}
		if err := p.ValidateEndEntityProfile(context.Background(), profile); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("invalid regex", func(t *testing.T) {
		cfg := &x509v1.EndEntityProfileConfig{
			SubjectDnAttributes: []*x509v1.EndEntityProfileSubjectDNAttribute{
				{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME, Validation: true, Regex: "["},
			},
		}
		profile := &endentityprofilev1.EndEntityProfile{}
		if err := setProviderConfig(profile, cfg); err != nil {
			t.Fatal(err)
		}
		if err := p.ValidateEndEntityProfile(context.Background(), profile); err == nil {
			t.Fatal("expected invalid regex error")
		}
	})

	t.Run("SAN slot defines allowed type", func(t *testing.T) {
		cfg := &x509v1.EndEntityProfileConfig{
			SubjectAlternativeNameAttributes: []*x509v1.EndEntityProfileSANAttribute{
				{AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, Modifiable: true},
			},
		}
		profile := &endentityprofilev1.EndEntityProfile{}
		if err := setProviderConfig(profile, cfg); err != nil {
			t.Fatal(err)
		}
		if err := p.ValidateEndEntityProfile(context.Background(), profile); err != nil {
			t.Fatal(err)
		}
	})
}

func setProviderConfig(profile *endentityprofilev1.EndEntityProfile, cfg *x509v1.EndEntityProfileConfig) error {
	anyCfg, err := anypb.New(cfg)
	if err != nil {
		return err
	}
	profile.ProviderConfig = anyCfg
	return nil
}
