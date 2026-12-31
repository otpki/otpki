package otpki_test

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	x509ca "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/otpki/otpki/test/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestApiPQStuff(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		rootCAProfileConfig, err := anypb.New(&x509ca.CertificateProfileConfig{
			BasicConstraintsValid:       true,
			MaxPathLength:               2,
			UseKeyUsage:                 true,
			KeyUsageCritical:            false, // revert to 'true' when ISSPKI-725 is closed
			IncludeSubjectKeyIdentifier: true,
			KeyUsages:                   []x509pb.KeyUsage{x509pb.KeyUsage_KEY_USAGE_CERT_SIGN, x509pb.KeyUsage_KEY_USAGE_CRL_SIGN},
		})
		tools.FatalIf(t, err)
		rootCAProfileResp := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "Root CA Profile",
			Description:      "Generated with seed script",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
			ValidityDuration: durationpb.New(24 * 365 * time.Hour),
			ProviderId:       "x509",
			ProviderConfig:   rootCAProfileConfig,
		})
		subCAProfileConfig, err := anypb.New(&x509ca.CertificateProfileConfig{
			BasicConstraintsValid:       true,
			UseKeyUsage:                 true,
			KeyUsageCritical:            false, // revert to 'true' when ISSPKI-725 is closed
			IncludeSubjectKeyIdentifier: true,
			KeyUsages:                   []x509pb.KeyUsage{x509pb.KeyUsage_KEY_USAGE_CERT_SIGN, x509pb.KeyUsage_KEY_USAGE_CRL_SIGN},
		})
		tools.FatalIf(t, err)
		subCAProfileResp := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "Sub CA Profile",
			Description:      "Generated with seed script",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_SUB_CA,
			ValidityDuration: durationpb.New(24 * 180 * time.Hour),
			ProviderId:       "x509",
			ProviderConfig:   subCAProfileConfig,
		})
		eeCertProfileResp := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "EE Cert Profile",
			Description:      "Generated with seed script",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(24 * 90 * time.Hour),
		})

		keyID := cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_RSA_2048)
		key2Resp := cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_RSA_2048)
		hybridRootAltKeyID := cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_DILITHIUM_5).String()
		hybridSubAltKeyID := cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_DILITHIUM_5).String()

		hybridRootCAConfig, err := anypb.New(&x509ca.AuthorityConfig{
			SubjectDnAttributes: []*x509pb.SubjectDNAttribute{
				{
					AttributeType:  x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
					AttributeValue: "HybridRootCA",
				},
			},
			SignatureAlgorithm:            x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_SHA256_WITH_RSA,
			AlternativeSignatureAlgorithm: x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_PURE_DILITHIUM_5,
		})
		tools.FatalIf(t, err)
		hybridRootCAID := cmn.CACreate(t, client, &caPB.CertificateAuthority{
			Name:                 "HYBRID CA WOW",
			KeyId:                new(keyID.String()),
			AlternativeKeyId:     &hybridRootAltKeyID,
			Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
			CertificateProfileId: rootCAProfileResp.String(),
			ProviderId:           "x509",
			ProviderConfig:       hybridRootCAConfig,
		})

		hybridSubCAConfig, err := anypb.New(&x509ca.AuthorityConfig{
			SubjectDnAttributes: []*x509pb.SubjectDNAttribute{
				{
					AttributeType:  x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
					AttributeValue: "HybridSubCA",
				},
			},
			SignatureAlgorithm:            x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_SHA256_WITH_RSA,
			AlternativeSignatureAlgorithm: x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_PURE_DILITHIUM_5,
		})
		tools.FatalIf(t, err)
		hybridRootCAIDStr := hybridRootCAID.String()
		scaID := cmn.CACreate(t, client, &caPB.CertificateAuthority{
			Name:                         "SUB HYBRID CA WOW",
			KeyId:                        new(key2Resp.String()),
			AlternativeKeyId:             &hybridSubAltKeyID,
			Issuer:                       caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_MANAGED_CA,
			IssuerCertificateAuthorityId: &hybridRootCAIDStr,
			CertificateProfileId:         subCAProfileResp.String(),
			ProviderId:                   "x509",
			ProviderConfig:               hybridSubCAConfig,
		})

		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{})
		eeProfileConfig, err := anypb.New(&x509ca.EndEntityProfileConfig{
			SubjectDnAttributes: []*x509ca.EndEntityProfileSubjectDNAttribute{{
				AttributeType:  x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
				AttributeValue: "IssuedFromHybridPQSubCA",
				Modifiable:     true,
			}},
		})
		tools.FatalIf(t, err)
		hybridEEProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "HybridPQSubCA EE Profile",
			Description:                   "Generated with seed script",
			DefaultCertificateProfileId:   new(eeCertProfileResp.String()),
			DefaultCertificateAuthorityId: new(scaID.String()),
			ProviderId:                    "x509",
			ProviderConfig:                eeProfileConfig,
		})
		hybridEEProfileIDStr := hybridEEProfileID.String()
		hybridEEID := cmn.EECreate(t, client, &eePB.EndEntity{
			LoginId:                "HybridPQSubCA EE",
			EndEntityProfileId:     hybridEEProfileIDStr,
			CertificateProfileId:   eeCertProfileResp.String(),
			CertificateAuthorityId: scaID.String(),
		})
		enrollResp := cmn.CreateEnrollment(t, client, &enrollPB.EnrollmentRequest{
			EndEntityId: &[]string{hybridEEID.String()}[0],
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		})
		require.NotNil(t, enrollResp.Certificate, "Certificate should be issued")

		// Raw CSR Upload w/ Alt subject key to exercise CSR PQ alt key validations
		altPrivate, err := mldsa.GenerateKey(mldsa.MLDSA44())
		tools.FatalIf(t, err)
		primaryPrivate, err := rsa.GenerateKey(rand.Reader, 2048)
		tools.FatalIf(t, err)
		csrRaw, err := x509.CreateCertificateRequestWithAltSigner(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "UploadedRawCSR"},
		}, primaryPrivate, altPrivate)
		tools.FatalIf(t, err)

		// Web enroll with a raw csr and issue cert
		rawCsrEEID := cmn.EECreate(t, client, &eePB.EndEntity{
			LoginId:                "HybridPQSubCA EE RawCSR",
			EndEntityProfileId:     enrollResp.EndEntity.EndEntityProfileId,
			CertificateProfileId:   enrollResp.EndEntity.CertificateProfileId,
			CertificateAuthorityId: enrollResp.EndEntity.CertificateAuthorityId,
		})
		rawCsrEEIDStr := rawCsrEEID.String()
		enrollReq2 := cmn.CreateEnrollment(t, client, &enrollPB.EnrollmentRequest{
			EndEntityId: &rawCsrEEIDStr,
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csrRaw,
			},
		})
		require.NotNil(t, enrollReq2.Certificate, "Certificate should be issued")
		require.NotEmpty(t, enrollReq2.Certificate.GetCertificateChain(), "Certificate chain should contain the issued certificate")
		parsedCert, err := x509.ParseCertificate(enrollReq2.Certificate.GetCertificateChain()[0].GetData())
		require.NoError(t, err)
		assert.Equal(t, parsedCert.AlternativeSignatureAlgorithm, x509.PureDilithium5, "CSR should have been signed with alt key")
	})
}
