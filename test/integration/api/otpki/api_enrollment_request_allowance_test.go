package otpki_test

import (
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	endEntityPB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1"
	endEntityPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1/end_entityv1connect"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestEnrollmentRequestAllowanceLifecycle(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)

		endEntityCertProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "REQUEST ALLOWANCE TEST CERTIFICATE PROFILE",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "REQUEST ALLOWANCE TEST EE PROFILE",
			DefaultCertificateProfileId:   new(endEntityCertProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
			AllowedRequests:               2,
		})
		eeProfileIDStr := eeProfileID.String()
		eeID := cmn.EECreate(t, client, &eePB.EndEntity{
			LoginId:                "allowance-lifecycle-ee",
			EndEntityProfileId:     eeProfileIDStr,
			CertificateProfileId:   endEntityCertProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})

		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "allowance-lifecycle-ee"}})

		initialEE := cmn.GetEE(t, client, eeID)
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, initialEE.EndEntity.Status)
		assert.EqualValues(t, 2, initialEE.EndEntity.RemainingRequests)

		t.Run("InvalidAttemptDoesNotConsumeRequests", func(t *testing.T) {
			eeIDStr := eeID.String()
			resp, data := cmn.CreateEnrollmentForExistingEndEntityRaw(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   []byte("not-a-valid-csr"),
				},
			}, "", "")
			assert.Equal(t, 400, resp.StatusCode)
			assert.Contains(t, string(data), `"code":3`)

			latestEE := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, latestEE.EndEntity.Status)
			assert.EqualValues(t, 2, latestEE.EndEntity.RemainingRequests)
		})

		t.Run("MultipleEnrollmentAttemptsAndStatusResets", func(t *testing.T) {
			eeIDStr := eeID.String()
			firstResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			})
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, firstResp.EndEntity.Status)
			assert.EqualValues(t, 1, firstResp.EndEntity.RemainingRequests)

			firstEE := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, firstEE.EndEntity.Status)
			assert.EqualValues(t, 1, firstEE.EndEntity.RemainingRequests)

			endEntitySvc := endEntityPBConnect.NewEndEntityServiceClient(connect.NewClient(connecthttp.NewTransport(client.HTTPClient, client.BaseURLStr, connecthttp.WithReadMaxBytes(0))))
			req := &endEntityPB.UpdateEndEntityRequest{
				EndEntity: &eePB.EndEntity{
					Id:                eeID.String(),
					Status:            eePB.EndEntityStatus_END_ENTITY_STATUS_NEW,
					RemainingRequests: firstEE.EndEntity.RemainingRequests,
				},
				UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"status"}},
			}
			_, err := endEntitySvc.UpdateEndEntity(client.ConnectContext(t.Context()), req)
			assert.NoError(t, err, "echoed read-only fields should be ignored when not targeted by the update mask")

			resetWhileNewEE := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, resetWhileNewEE.EndEntity.Status)
			assert.EqualValues(t, 2, resetWhileNewEE.EndEntity.RemainingRequests, "explicit NEW -> NEW admin reset should reapply profile allowance")

			secondResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			})
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, secondResp.EndEntity.Status)
			assert.EqualValues(t, 1, secondResp.EndEntity.RemainingRequests)

			thirdResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			})
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, thirdResp.EndEntity.Status)
			assert.EqualValues(t, 0, thirdResp.EndEntity.RemainingRequests)

			exhaustedEE := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, exhaustedEE.EndEntity.Status)
			assert.EqualValues(t, 0, exhaustedEE.EndEntity.RemainingRequests)

			resp, data := cmn.CreateEnrollmentForExistingEndEntityRaw(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			}, "", "")
			assert.Equal(t, 400, resp.StatusCode)
			assert.Contains(t, string(data), `"code":9`)
			assert.Contains(t, string(data), "end entity is not in a valid state for enrollment")

			resp, data = cmn.EEPartialUpdateRaw(t, client, eeID, &eePB.EndEntity{
				RemainingRequests: 99,
			})
			assert.Equal(t, 400, resp.StatusCode)
			assert.Contains(t, string(data), `"code":3`)
			assert.Contains(t, string(data), "end entity data is invalid")

			editedEE := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, editedEE.EndEntity.Status)
			assert.EqualValues(t, 0, editedEE.EndEntity.RemainingRequests)

			resp, data = cmn.CreateEnrollmentForExistingEndEntityRaw(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			}, "", "")
			assert.Equal(t, 400, resp.StatusCode)
			assert.Contains(t, string(data), `"code":9`)
			assert.Contains(t, string(data), "end entity is not in a valid state for enrollment")

			cmn.EEPartialUpdate(t, client, eeID, &eePB.EndEntity{
				Status: eePB.EndEntityStatus_END_ENTITY_STATUS_NEW,
			})

			// the read can land on a peer replica whose store cache learns
			// of the write through pulse invalidation - allow it to converge
			var resetEE *endEntityPB.GetEndEntityResponse
			require.Eventually(t, func() bool {
				resetEE = cmn.GetEE(t, client, eeID)
				return resetEE.EndEntity.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_NEW &&
					assert.ObjectsAreEqualValues(2, resetEE.EndEntity.RemainingRequests)
			}, 10*time.Second, 50*time.Millisecond)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, resetEE.EndEntity.Status)
			assert.EqualValues(t, 2, resetEE.EndEntity.RemainingRequests)

			cmn.EEPartialUpdate(t, client, eeID, &eePB.EndEntity{
				Status: eePB.EndEntityStatus_END_ENTITY_STATUS_FAILED,
			})

			var failedEE *endEntityPB.GetEndEntityResponse
			require.Eventually(t, func() bool {
				failedEE = cmn.GetEE(t, client, eeID)
				return failedEE.EndEntity.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_FAILED &&
					assert.ObjectsAreEqualValues(2, failedEE.EndEntity.RemainingRequests)
			}, 10*time.Second, 50*time.Millisecond)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_FAILED, failedEE.EndEntity.Status)
			assert.EqualValues(t, 2, failedEE.EndEntity.RemainingRequests)

			retryResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			})
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, retryResp.EndEntity.Status)
			assert.EqualValues(t, 1, retryResp.EndEntity.RemainingRequests)

			finalEE := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, finalEE.EndEntity.Status)
			assert.EqualValues(t, 1, finalEE.EndEntity.RemainingRequests)
		})
	})
}

func TestRenewalBeforeExpirationDoesNotConsumeRequests(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)

		endEntityCertProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "RENEWAL WINDOW TEST CERTIFICATE PROFILE",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                             "RENEWAL WINDOW TEST EE PROFILE",
			DefaultCertificateProfileId:      new(endEntityCertProfileID.String()),
			DefaultCertificateAuthorityId:    new(caID.String()),
			AllowedRequests:                  1,
			AllowRenewalBeforeExpirationDays: 2,
		})
		eeProfileIDStr := eeProfileID.String()
		eeID := cmn.EECreate(t, client, &eePB.EndEntity{
			LoginId:                "renewal-window-ee",
			EndEntityProfileId:     eeProfileIDStr,
			CertificateProfileId:   endEntityCertProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})

		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "renewal-window-ee"}})

		eeIDStr := eeID.String()
		initialResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
			EndEntityId: &eeIDStr,
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		})
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, initialResp.EndEntity.Status)
		assert.EqualValues(t, 0, initialResp.EndEntity.RemainingRequests)

		secondResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
			EndEntityId: &eeIDStr,
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		})
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, secondResp.EndEntity.Status)
		assert.EqualValues(t, 0, secondResp.EndEntity.RemainingRequests)

		thirdResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
			EndEntityId: &eeIDStr,
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		})
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, thirdResp.EndEntity.Status)
		assert.EqualValues(t, 0, thirdResp.EndEntity.RemainingRequests)

		finalEE := cmn.GetEE(t, client, eeID)
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, finalEE.EndEntity.Status)
		assert.EqualValues(t, 0, finalEE.EndEntity.RemainingRequests)
	})
}
