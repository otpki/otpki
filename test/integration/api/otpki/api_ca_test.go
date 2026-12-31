package otpki_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

func caAuthorityConfigWithCrl(t *testing.T, crlValidity time.Duration) *anypb.Any {
	t.Helper()
	cfg := &x509v1.AuthorityConfig{
		SubjectDnAttributes: []*x509pb.SubjectDNAttribute{
			{
				AttributeType:  x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
				AttributeValue: "Test Root CA",
			},
		},
		SignatureAlgorithm: x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_SHA256_WITH_RSA,
	}
	// An omitted validity period disables automatic CRL generation.
	if crlValidity != 0 {
		cfg.CrlValidityPeriod = durationpb.New(crlValidity)
	}
	cfgAny, err := anypb.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return cfgAny
}

func TestCARoutes(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caKeyID := cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_RSA_4096)
		rootCertProfID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "Testing Root Certificate Profile",
			Description:      "A root certificate profile for testing purposes.",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
			ValidityDuration: durationpb.New(5 * 365 * 24 * time.Hour),
		})

		caID := cmn.CACreate(t, client, &caPB.CertificateAuthority{
			Name:                 "Test Root CA",
			Description:          "A root certificate authority for testing purposes.",
			KeyId:                new(caKeyID.String()),
			Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
			CertificateProfileId: rootCertProfID.String(),
			ProviderId:           "x509",
			ProviderConfig:       caAuthorityConfigWithCrl(t, 5*time.Minute),
		})

		cmn.CAUpdate(t, client, &caPB.CertificateAuthority{
			Id:                   caID.String(),
			Name:                 "Test Root CA",
			Description:          "A root certificate authority for testing purposes.",
			KeyId:                new(caKeyID.String()),
			Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
			CertificateProfileId: rootCertProfID.String(),
			ProviderId:           "x509",
			ProviderConfig:       caAuthorityConfigWithCrl(t, 0),
		})

		cmn.CAUpdate(t, client, &caPB.CertificateAuthority{
			Id:                   caID.String(),
			Name:                 "Test Root CA",
			Description:          "A root certificate authority for testing purposes.",
			KeyId:                new(caKeyID.String()),
			Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
			CertificateProfileId: rootCertProfID.String(),
			ProviderId:           "x509",
			ProviderConfig:       caAuthorityConfigWithCrl(t, time.Hour*5),
		})

		cmn.CADelete(t, client, caID)
	})
}

func TestCertificateAuthorityStatusLifecycle(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()

		keyID := cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_RSA_4096)
		rootCertProfID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "CA Status Lifecycle Profile " + uuid.NewString(),
			Description:      "A root certificate profile for the status lifecycle test.",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
			ValidityDuration: durationpb.New(5 * 365 * 24 * time.Hour),
		})

		createCA := func(name string, issuer caPB.CertificateAuthorityIssuer, profileID uuid.UUID) uuid.UUID {
			t.Helper()
			return cmn.CACreate(t, client, &caPB.CertificateAuthority{
				Name:                 name,
				Description:          "A certificate authority for the status lifecycle test.",
				KeyId:                new(keyID.String()),
				Issuer:               issuer,
				CertificateProfileId: profileID.String(),
				ProviderId:           "x509",
				ProviderConfig:       cmn.X509AuthorityConfigAny(name, 30*time.Minute),
			})
		}

		assertStatus := func(caID uuid.UUID, want caPB.CertificateAuthorityStatus) {
			t.Helper()
			// the read can land on a peer replica whose store cache learns
			// of the write through pulse invalidation - allow it to converge.
			// write-driven statuses flush in milliseconds; EXPIRED is computed
			// on read, so a stale hit can only age out by cache TTL
			require.Eventually(t, func() bool {
				resp := cmn.GetCA(t, client, caID)
				return assert.ObjectsAreEqual(want, resp.CertificateAuthority.Status)
			}, 75*time.Second, 250*time.Millisecond)
		}

		t.Run("WaitingForCertificateResponse", func(t *testing.T) {
			t.Parallel()
			caID := createCA("Waiting CA "+uuid.NewString(), caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_EXTERNAL_CA, rootCertProfID)
			assertStatus(caID, caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_WAITING_FOR_CERTIFICATE_RESPONSE)
		})

		t.Run("Active", func(t *testing.T) {
			t.Parallel()
			caID := createCA("Active CA "+uuid.NewString(), caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED, rootCertProfID)
			assertStatus(caID, caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE)
		})

		t.Run("OfflineAndReactivate", func(t *testing.T) {
			t.Parallel()
			caID := createCA("Offline CA "+uuid.NewString(), caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED, rootCertProfID)
			cmn.CADeactivate(t, client, caID)
			assertStatus(caID, caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_OFFLINE)
			cmn.CAActivate(t, client, caID)
			assertStatus(caID, caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE)
		})

		t.Run("Expired", func(t *testing.T) {
			t.Parallel()
			shortLivedProfID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:             "Short-Lived CA Profile " + uuid.NewString(),
				Description:      "A profile that produces a CA certificate that expires quickly.",
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
				ValidityOffset:   durationpb.New(time.Second),
				ValidityDuration: durationpb.New(2 * time.Second),
			})
			caID := createCA("Expired CA "+uuid.NewString(), caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED, shortLivedProfID)
			assertStatus(caID, caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE)
			time.Sleep(3 * time.Second)
			assertStatus(caID, caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_EXPIRED)
		})

		t.Run("Revoked", func(t *testing.T) {
			t.Parallel()
			caID := createCA("Revoked CA "+uuid.NewString(), caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED, rootCertProfID)
			cmn.CARevoke(t, client, caID, "compromised")
			assertStatus(caID, caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_REVOKED)
		})

		t.Run("External", func(t *testing.T) {
			t.Parallel()
			externalProfID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:             "External CA Profile " + uuid.NewString(),
				Description:      "A profile for importing an external CA certificate.",
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
				ValidityDuration: durationpb.New(5 * 365 * 24 * time.Hour),
			})
			name := "External Test Root CA " + uuid.NewString()
			chain, _ := cmn.SelfSignedRootCertificate(t, name, time.Now().UTC(), time.Now().Add(time.Hour).UTC())
			caID := cmn.CAImport(t, client, &caPB.CertificateAuthority{
				Name:                 name,
				Description:          "An external certificate authority used only as a trust anchor.",
				Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_EXTERNAL_CA,
				CertificateProfileId: externalProfID.String(),
				ProviderId:           "x509",
				ProviderConfig:       cmn.X509AuthorityConfigAny(name, 0),
			}, []*caPB.CertificateAuthorityArtifact{chain})
			resp := cmn.GetCA(t, client, caID)
			ca := resp.CertificateAuthority
			assert.Equal(t, caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_EXTERNAL, ca.Status)
			assert.Empty(t, ca.GetKeyId(), "external CA must not reference a local signing key")
			assert.Empty(t, ca.AlternativeKeyId)
			assert.NotEmpty(t, ca.CertificateChain, "external CA must return the imported certificate chain")
			assert.Equal(t, chain.Format, ca.CertificateChain[0].Format)
			assert.Equal(t, chain.Data, ca.CertificateChain[0].Data)
			assert.Empty(t, ca.RolloverCertificateChain)
			assert.Empty(t, ca.RenewedCertificates)
		})

		t.Run("StatusDirectUpdateRejected", func(t *testing.T) {
			t.Parallel()
			caID := createCA("Protected CA "+uuid.NewString(), caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED, rootCertProfID)
			cmn.CAUpdateStatusExpectsRejected(t, client, caID, caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_EXPIRED)
		})
	})
}
