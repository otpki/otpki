package common

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	stdx509 "github.com/otpki/iogo/crypto/x509"

	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	profilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

func X509AuthorityConfigAny(subjectCN string, crlValidity time.Duration) *anypb.Any {
	cfg := &x509v1.AuthorityConfig{
		SubjectDnAttributes: []*x509pb.SubjectDNAttribute{
			{
				AttributeType:  x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
				AttributeValue: subjectCN,
			},
		},
	}
	if crlValidity > 0 {
		cfg.CrlValidityPeriod = durationpb.New(crlValidity)
	}
	cfgAny, err := anypb.New(cfg)
	if err != nil {
		panic(err)
	}
	return cfgAny
}

func X509CertificateProfileConfig(purpose profilePB.CertificateProfilePurpose) *x509v1.CertificateProfileConfig {
	cfg := &x509v1.CertificateProfileConfig{
		SignatureAlgorithm:        x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_SHA256_WITH_RSA,
		AllowCsrSubjectDnOverride: true,
	}
	switch purpose {
	case profilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
		profilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_SUB_CA:
		cfg.BasicConstraintsValid = true
		cfg.IncludeSubjectKeyIdentifier = true
		cfg.UseKeyUsage = true
		cfg.KeyUsageCritical = true
		cfg.KeyUsages = []x509pb.KeyUsage{
			x509pb.KeyUsage_KEY_USAGE_DIGITAL_SIGNATURE,
			x509pb.KeyUsage_KEY_USAGE_CERT_SIGN,
			x509pb.KeyUsage_KEY_USAGE_CRL_SIGN,
			x509pb.KeyUsage_KEY_USAGE_KEY_ENCIPHERMENT,
		}
	default:
		cfg.UseKeyUsage = true
		cfg.KeyUsageCritical = true
		cfg.KeyUsages = []x509pb.KeyUsage{
			x509pb.KeyUsage_KEY_USAGE_DIGITAL_SIGNATURE,
			x509pb.KeyUsage_KEY_USAGE_KEY_ENCIPHERMENT,
		}
	}
	return cfg
}

func X509CertificateProfileConfigAny(purpose profilePB.CertificateProfilePurpose) *anypb.Any {
	cfgAny, err := anypb.New(X509CertificateProfileConfig(purpose))
	if err != nil {
		panic(err)
	}
	return cfgAny
}

func X509EndEntityProfileConfigAny() *anypb.Any {
	cfg := &x509v1.EndEntityProfileConfig{
		SubjectDnAttributes: []*x509v1.EndEntityProfileSubjectDNAttribute{
			{
				AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
				Modifiable:    true,
			},
			{
				AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATION,
				Modifiable:    true,
			},
		},
	}
	cfgAny, err := anypb.New(cfg)
	if err != nil {
		panic(err)
	}
	return cfgAny
}

func X509EndEntityConfigAny() *anypb.Any {
	cfg := &x509v1.EndEntityConfig{}
	cfgAny, err := anypb.New(cfg)
	if err != nil {
		panic(err)
	}
	return cfgAny
}

func EnsureX509CertificateProfileDefaults(prof *profilePB.CertificateProfile) {
	if prof.ProviderId == "" {
		prof.ProviderId = "x509"
	}
	if prof.ProviderConfig == nil {
		prof.ProviderConfig = X509CertificateProfileConfigAny(prof.Purpose)
	}
}

func EnsureX509CertificateAuthorityDefaults(ca *caPB.CertificateAuthority, crlValidity time.Duration) {
	if ca.ProviderId == "" {
		ca.ProviderId = "x509"
	}
	if ca.ProviderConfig == nil {
		ca.ProviderConfig = X509AuthorityConfigAny(ca.Name, crlValidity)
	}
}

func EnsureX509EndEntityProfileDefaults(prof *eeProfilePB.EndEntityProfile) {
	if prof.ProviderId == "" {
		prof.ProviderId = "x509"
	}
	if prof.ProviderConfig == nil {
		prof.ProviderConfig = X509EndEntityProfileConfigAny()
	}
	if prof.AllowedRequests == 0 {
		prof.AllowedRequests = 1
	}
}

func EnsureX509EndEntityDefaults(ee *eePB.EndEntity) {
	if ee.ProviderId == "" {
		ee.ProviderId = "x509"
	}
	if ee.ProviderConfig == nil {
		ee.ProviderConfig = X509EndEntityConfigAny()
	}
}

func SelfSignedRootCertificate(t *testing.T, cn string, notBefore, notAfter time.Time) (*caPB.CertificateAuthorityArtifact, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &stdx509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              stdx509.KeyUsageCertSign | stdx509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := stdx509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &caPB.CertificateAuthorityArtifact{Format: "x509-der", Data: der}, key
}
