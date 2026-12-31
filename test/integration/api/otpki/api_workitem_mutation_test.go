package otpki_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	endEntityPB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

func decodeEndEntityMutation(t *testing.T, wi *authPB.WorkItem) *endEntityPB.CreateEndEntityRequest {
	t.Helper()
	require.NotNil(t, wi.PendingData, "work item should carry pending data")
	var mutation endEntityPB.CreateEndEntityRequest
	require.NoError(t, wi.PendingData.UnmarshalTo(&mutation))
	return &mutation
}

func TestWorkItemPendingDataMutation(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()

		// Test env builder: keys, cert profile, ca, ee cert profile, ee profile, and pending WI

		caKeyID := cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_RSA_4096)

		rootCertProfID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "WI Mutation Root Certificate Profile",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
			ValidityDuration: durationpb.New(5 * 365 * 24 * time.Hour),
		})

		caID := cmn.CACreate(t, client, &caPB.CertificateAuthority{
			Name:                 "WI Mutation Root CA",
			KeyId:                new(caKeyID.String()),
			Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
			CertificateProfileId: rootCertProfID.String(),
			ProviderId:           "x509",
			ProviderConfig:       cmn.X509AuthorityConfigAny("WI Mutation Root CA", 5*time.Minute),
		})

		currentUser := cmn.GetCurrentUser(t, client)

		// EE profile gated by the given approval profile via the certificate profile
		createGatedEEProfile := func(t *testing.T, name string, approvalProfileID uuid.UUID) (uuid.UUID, uuid.UUID) {
			t.Helper()
			approvalProfileIDStr := approvalProfileID.String()
			gatedCertProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:                              name + " Cert Profile",
				Purpose:                           certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration:                  durationpb.New(1 * time.Hour),
				AddEditEndEntityApprovalProfileId: &approvalProfileIDStr,
			})
			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          name,
				DefaultCertificateProfileId:   new(gatedCertProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
				AllowedRequests:               1,
				UseEmail:                      true,
				EmailDomainModifiable:         true,
			})
			return eeProfileID, gatedCertProfileID
		}

		createPendingEEWorkItem := func(t *testing.T, eeProfileID, gatedCertProfileID uuid.UUID, loginID string) (uuid.UUID, *authPB.WorkItem) {
			t.Helper()
			eeProfileIDStr := eeProfileID.String()
			eeID := cmn.EECreate(t, client, &eePB.EndEntity{
				LoginId:                loginID,
				Email:                  "before@example.com",
				Description:            "before edit",
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   gatedCertProfileID.String(),
				CertificateAuthorityId: caID.String(),
			})
			wi := cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
			return eeID, wi
		}

		// Normal edit then approve flow
		t.Run("EditPendingCreateMutationThenApprove", func(t *testing.T) {
			approvalProfileID := cmn.ApprovalProfileCreate(t, client, &authPB.ApprovalProfile{
				Name:                 "WI Mutation Edit Approval Profile",
				NumApprovalsRequired: 1,
				ApproverUserIds:      []string{currentUser.Id},
			})
			eeProfileID, gatedCertProfileID := createGatedEEProfile(t, "WI Mutation Edit EE Profile", approvalProfileID)
			eeID, wi := createPendingEEWorkItem(t, eeProfileID, gatedCertProfileID, "wi-edit-target")

			mutation := decodeEndEntityMutation(t, wi)
			assert.Equal(t, "before@example.com", mutation.EndEntity.Email)

			// Mutate as approver
			mutation.EndEntity.Email = "after@example.com"
			mutation.EndEntity.Description = "after edit"
			edited, err := anypb.New(mutation)
			require.NoError(t, err)

			updated := cmn.UpdateWorkItemPendingData(t, client, wi.GetIdUUID(), edited)
			assert.Empty(t, updated.Approvals, "editing pending data should reset approvals")
			updatedMutation := decodeEndEntityMutation(t, updated)
			assert.Equal(t, "after@example.com", updatedMutation.EndEntity.Email)

			cmn.ApproveWorkItem(t, client, wi.GetIdUUID())

			eeResp := cmn.GetEE(t, client, eeID)
			assert.Equal(t, "after@example.com", eeResp.EndEntity.Email, "approved EE should reflect the edited mutation")
			assert.Equal(t, "after edit", eeResp.EndEntity.Description)
		})

		// Validates that edits in flight reset the pending approver count
		t.Run("EditResetsExistingApprovals", func(t *testing.T) {
			approvalProfileID := cmn.ApprovalProfileCreate(t, client, &authPB.ApprovalProfile{
				Name:                 "WI Mutation Reset Approval Profile",
				NumApprovalsRequired: 2,
				ApproverUserIds:      []string{currentUser.Id},
			})
			eeProfileID, gatedCertProfileID := createGatedEEProfile(t, "WI Mutation Reset EE Profile", approvalProfileID)
			_, wi := createPendingEEWorkItem(t, eeProfileID, gatedCertProfileID, "wi-reset-target")

			cmn.ApproveWorkItem(t, client, wi.GetIdUUID())
			approvedOnce := cmn.GetWorkItem(t, client, wi.GetIdUUID())
			assert.Equal(t, authPB.WorkItemStatus_WORK_ITEM_STATUS_PENDING, approvedOnce.Status)
			require.Len(t, approvedOnce.Approvals, 1)

			mutation := decodeEndEntityMutation(t, wi)
			mutation.EndEntity.Description = "reset my approvals"
			edited, err := anypb.New(mutation)
			require.NoError(t, err)
			updated := cmn.UpdateWorkItemPendingData(t, client, wi.GetIdUUID(), edited)
			assert.Empty(t, updated.Approvals)

			// Same user can approve again only because the reset dropped their prior approval
			cmn.ApproveWorkItem(t, client, wi.GetIdUUID())
			reapproved := cmn.GetWorkItem(t, client, wi.GetIdUUID())
			assert.Equal(t, authPB.WorkItemStatus_WORK_ITEM_STATUS_PENDING, reapproved.Status)
			assert.Len(t, reapproved.Approvals, 1)
		})

		// Just being careful
		t.Run("RejectsMismatchedPendingDataType", func(t *testing.T) {
			approvalProfileID := cmn.ApprovalProfileCreate(t, client, &authPB.ApprovalProfile{
				Name:                 "WI Mutation Type Approval Profile",
				NumApprovalsRequired: 1,
				ApproverUserIds:      []string{currentUser.Id},
			})
			eeProfileID, gatedCertProfileID := createGatedEEProfile(t, "WI Mutation Type EE Profile", approvalProfileID)
			_, wi := createPendingEEWorkItem(t, eeProfileID, gatedCertProfileID, "wi-type-target")

			swapped, err := anypb.New(&eePB.EndEntity{Id: uuid.NewString()})
			require.NoError(t, err)
			resp, data := cmn.UpdateWorkItemPendingDataRaw(t, client, wi.GetIdUUID(), swapped)
			assert.Equal(t, 400, resp.StatusCode, "pending data type swap should be rejected: %s", string(data))
		})

		// Rejecting edits after an approval/edit race between two or more
		t.Run("RejectsEditWhenNoLongerPending", func(t *testing.T) {
			approvalProfileID := cmn.ApprovalProfileCreate(t, client, &authPB.ApprovalProfile{
				Name:                 "WI Mutation Completed Approval Profile",
				NumApprovalsRequired: 1,
				ApproverUserIds:      []string{currentUser.Id},
			})
			eeProfileID, gatedCertProfileID := createGatedEEProfile(t, "WI Mutation Completed EE Profile", approvalProfileID)
			_, wi := createPendingEEWorkItem(t, eeProfileID, gatedCertProfileID, "wi-completed-target")

			cmn.ApproveWorkItem(t, client, wi.GetIdUUID())

			mutation := decodeEndEntityMutation(t, wi)
			mutation.EndEntity.Description = "too late"
			edited, err := anypb.New(mutation)
			require.NoError(t, err)
			resp, data := cmn.UpdateWorkItemPendingDataRaw(t, client, wi.GetIdUUID(), edited)
			assert.Equal(t, 400, resp.StatusCode, "editing a completed work item should fail: %s", string(data))
		})

		// Approval profile gates edits
		t.Run("RejectsEditByNonApprover", func(t *testing.T) {
			otherUserID := cmn.UserCreate(t, client, &authPB.User{
				Username: "wi-mutation-other-approver",
				Email:    "other.approver@example.com",
			})
			approvalProfileID := cmn.ApprovalProfileCreate(t, client, &authPB.ApprovalProfile{
				Name:                 "WI Mutation Foreign Approval Profile",
				NumApprovalsRequired: 1,
				ApproverUserIds:      []string{otherUserID.String()},
			})
			eeProfileID, gatedCertProfileID := createGatedEEProfile(t, "WI Mutation Foreign EE Profile", approvalProfileID)
			_, wi := createPendingEEWorkItem(t, eeProfileID, gatedCertProfileID, "wi-foreign-target")

			mutation := decodeEndEntityMutation(t, wi)
			mutation.EndEntity.Description = fmt.Sprintf("edited by non approver %s", currentUser.Username)
			edited, err := anypb.New(mutation)
			require.NoError(t, err)
			resp, data := cmn.UpdateWorkItemPendingDataRaw(t, client, wi.GetIdUUID(), edited)
			assert.Equal(t, 403, resp.StatusCode, "non approver edit should be forbidden: %s", string(data))
		})
	})
}
