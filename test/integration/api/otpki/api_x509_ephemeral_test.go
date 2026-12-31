package otpki_test

import (
	"crypto/x509/pkix"
	"fmt"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/google/uuid"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	certificatePublicv1 "github.com/otpki/otpki/gen/otpki/public/issuance/certificate/v1"
	endEntityPB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/otpki/pgprotopaginate/paginate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/durationpb"
)

// unique appends a short UUID suffix to a prefix so test-scoped names, login
// IDs, and common names do not collide across parallel permutations or subtests.
func unique(prefix string) string {
	return fmt.Sprintf("%s-%s", prefix, uuid.NewString()[:8])
}

// ephemeralRootCA creates an active self-signed x509 root CA with the requested
// ephemeral behavior flags set.
func ephemeralRootCA(t *testing.T, client *api.Client, ephemeralEndEntity, ephemeralCertificate, leaveEndEntityUnfinished bool) uuid.UUID {
	t.Helper()
	caName := unique("Ephemeral Test Root CA")
	keyID := cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_RSA_4096)
	rootProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
		Name:             unique("Ephemeral Test Root Certificate Profile"),
		Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
		ValidityDuration: durationpb.New(5 * 365 * 24 * time.Hour),
	})
	ca := &caPB.CertificateAuthority{
		Name:                     caName,
		Description:              "A root CA for ephemeral x509 tests.",
		KeyId:                    new(keyID.String()),
		Issuer:                   caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
		CertificateProfileId:     rootProfileID.String(),
		ProviderId:               "x509",
		ProviderConfig:           cmn.X509AuthorityConfigAny(caName, 30*time.Minute),
		EphemeralEndEntity:       ephemeralEndEntity,
		EphemeralCertificate:     ephemeralCertificate,
		LeaveEndEntityUnfinished: leaveEndEntityUnfinished,
	}
	return cmn.CACreate(t, client, ca)
}

func TestEphemeralX509Certificates(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()

		t.Run("CertificateProfileFlag", func(t *testing.T) {
			caID := ephemeralRootCA(t, client, false, false, false)

			ephemeralCertProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:                 unique("Ephemeral Certificate Profile"),
				Purpose:              certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration:     durationpb.New(1 * time.Hour),
				EphemeralCertificate: true,
			})

			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          unique("Ephemeral Certificate EE Profile"),
				DefaultCertificateProfileId:   new(ephemeralCertProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
				AllowedRequests:               1,
			})
			eeProfileIDStr := eeProfileID.String()

			loginID := unique("ephemeral-cert-ee")
			ee := &eePB.EndEntity{
				LoginId:                loginID,
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   ephemeralCertProfileID.String(),
				CertificateAuthorityId: caID.String(),
			}
			eeID := cmn.EECreate(t, client, ee)

			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: loginID}})
			eeIDStr := eeID.String()
			resp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			})

			require.NotNil(t, resp.Certificate, "enrollment with an ephemeral certificate profile should return a certificate")
			assert.Equal(t, "", resp.Certificate.GetId(), "ephemeral certificate must not be persisted and should have no id")
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, resp.EndEntity.Status, "persisted end entity should be consumed")
			assert.EqualValues(t, 0, resp.EndEntity.RemainingRequests, "persisted end entity remaining requests should be consumed")

			certList := cmn.GetList[*certificatePublicv1.GetCertificateListResponse](t, client, "certificates", paginate.NewQueryClient().
				Eq("serial_display", resp.Certificate.SerialDisplay))
			assert.EqualValues(t, 0, certList.Pagination.TotalCount, "ephemeral certificate should not appear in the certificate list")
		})

		t.Run("CertificateAuthorityFlag", func(t *testing.T) {
			caID := ephemeralRootCA(t, client, false, true, false)

			certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:             unique("Ephemeral CA Cert Profile"),
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration: durationpb.New(1 * time.Hour),
			})

			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          unique("Ephemeral CA EE Profile"),
				DefaultCertificateProfileId:   new(certProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
				AllowedRequests:               1,
			})
			eeProfileIDStr := eeProfileID.String()

			loginID := unique("ephemeral-ca-cert-ee")
			ee := &eePB.EndEntity{
				LoginId:                loginID,
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   certProfileID.String(),
				CertificateAuthorityId: caID.String(),
			}
			eeID := cmn.EECreate(t, client, ee)

			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: loginID}})
			eeIDStr := eeID.String()
			resp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			})

			require.NotNil(t, resp.Certificate, "enrollment with an ephemeral certificate CA should return a certificate")
			assert.Equal(t, "", resp.Certificate.GetId(), "ephemeral certificate must not be persisted and should have no id")
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, resp.EndEntity.Status)
			assert.EqualValues(t, 0, resp.EndEntity.RemainingRequests)

			certList := cmn.GetList[*certificatePublicv1.GetCertificateListResponse](t, client, "certificates", paginate.NewQueryClient().
				Eq("serial_display", resp.Certificate.SerialDisplay))
			assert.EqualValues(t, 0, certList.Pagination.TotalCount, "ephemeral certificate should not appear in the certificate list")
		})
	})
}

func TestEphemeralX509EndEntity(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID := ephemeralRootCA(t, client, true, false, false)

		certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             unique("Ephemeral EE Cert Profile"),
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})

		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          unique("Ephemeral EE Profile"),
			DefaultCertificateProfileId:   new(certProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
			AllowedRequests:               3,
		})
		eeProfileIDStr := eeProfileID.String()

		loginID := unique("inline-ephemeral-ee")
		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: loginID}})

		resp := cmn.CreateEnrollmentWithEndEntity(t, client, &enrollPB.EnrollmentRequest{
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		}, &eePB.EndEntity{
			LoginId:                loginID,
			EndEntityProfileId:     eeProfileIDStr,
			CertificateProfileId:   certProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})

		require.NotNil(t, resp.Certificate, "inline ephemeral end entity enrollment should issue a certificate")
		assert.Equal(t, uuid.Nil, resp.EndEntity.GetIdUUID(), "ephemeral end entity should not be persisted and should have no id")
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, resp.EndEntity.Status, "ephemeral end entity should remain in NEW state")
		assert.EqualValues(t, 3, resp.EndEntity.RemainingRequests, "ephemeral end entity request counter should not be consumed")
		assert.NotEmpty(t, resp.Certificate.GetId(), "certificate should be persisted when only the end entity is ephemeral")

		require.NotNil(t, resp.Certificate.IssuanceMetadata)
		assert.Equal(t, "", resp.Certificate.IssuanceMetadata.GetEndEntityId(), "persisted certificate should not be linked to an ephemeral end entity")

		eeList := cmn.GetList[*endEntityPB.GetEndEntityListResponse](t, client, "end-entities", paginate.NewQueryClient().
			Eq("login_id", loginID))
		assert.EqualValues(t, 0, eeList.Pagination.TotalCount, "ephemeral end entity should not appear in the end entity list")
	})
}

func TestX509LeaveEndEntityUnfinished(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID := ephemeralRootCA(t, client, false, false, true)

		certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             unique("Leave Unfinished Cert Profile"),
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})

		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          unique("Leave Unfinished EE Profile"),
			DefaultCertificateProfileId:   new(certProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
			AllowedRequests:               2,
		})
		eeProfileIDStr := eeProfileID.String()

		loginID := unique("leave-unfinished-ee")
		ee := &eePB.EndEntity{
			LoginId:                loginID,
			EndEntityProfileId:     eeProfileIDStr,
			CertificateProfileId:   certProfileID.String(),
			CertificateAuthorityId: caID.String(),
		}
		eeID := cmn.EECreate(t, client, ee)

		initialEE := cmn.GetEE(t, client, eeID)
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, initialEE.EndEntity.Status)
		assert.EqualValues(t, 2, initialEE.EndEntity.RemainingRequests)

		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: loginID}})
		eeIDStr := eeID.String()
		firstResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
			EndEntityId: &eeIDStr,
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		})

		require.NotNil(t, firstResp.Certificate, "leave-unfinished enrollment should issue a certificate")
		assert.NotEqual(t, "", firstResp.Certificate.GetId(), "certificate should be persisted")
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, firstResp.EndEntity.Status, "end entity should remain in NEW state when left unfinished")
		assert.EqualValues(t, 2, firstResp.EndEntity.RemainingRequests, "end entity remaining requests should not be consumed")

		secondResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
			EndEntityId: &eeIDStr,
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		})
		require.NotNil(t, secondResp.Certificate, "leave-unfinished end entity should be eligible for re-enrollment")
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, secondResp.EndEntity.Status)
		assert.EqualValues(t, 2, secondResp.EndEntity.RemainingRequests, "end entity remaining requests should stay unchanged after re-enrollment")

		finalEE := cmn.GetEE(t, client, eeID)
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, finalEE.EndEntity.Status)
		assert.EqualValues(t, 2, finalEE.EndEntity.RemainingRequests)
	})
}
