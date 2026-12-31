package otpki_test

import (
	"context"
	"crypto/x509/pkix"
	"fmt"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	certPB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	endEntityPB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/enrollment/enroller"
	"github.com/otpki/otpki/pkg/config"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/samber/do/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/durationpb"
)

type approvalInternalSetup struct {
	client      *api.Client
	db          database.Querier
	enrollerSvc enroller.Service
}

func fullSetupWithEnroller(t *testing.T, permutation api.TestPermutation) *approvalInternalSetup {
	t.Helper()

	dbPool := api.GetPreparedTestingDB(t)
	namespace := api.CreateTestingNamespace(t, dbPool, permutation)
	proxyTargets, injectors := api.StartAppInstances(t, permutation, dbPool, namespace)
	proxy := api.StartTLSProxy(t, proxyTargets...)

	setup := &approvalInternalSetup{
		client: api.NewClient(t, proxy.Client(), proxy.URL, injectors),
	}

	for _, injector := range injectors {
		if setup.db == nil {
			setup.db = do.MustInvoke[database.Querier](injector)
		}

		conf := do.MustInvoke[config.Config](injector)
		// The enrollment service runs local to the issuance app, so the enroller
		// service can be resolved from any injector that hosts either service.
		if setup.enrollerSvc == nil && (conf.App.EnrollmentService || conf.App.IssuanceService) {
			setup.enrollerSvc = do.MustInvoke[enroller.Service](injector)
		}
	}

	require.NotNil(t, setup.db)
	require.NotNil(t, setup.enrollerSvc)

	return setup
}

func superAdminContext(ctx context.Context) context.Context {
	return authsdk.OverrideUserPrincipal(ctx, authsdk.SuperAdmin)
}

// pkcs10Artifact wraps a DER-encoded CSR into an enrollment request artifact.
func pkcs10Artifact(csr []byte) *caPB.CertificateAuthorityArtifact {
	return &caPB.CertificateAuthorityArtifact{Format: "pkcs10-der", Data: csr}
}

// requireNoEnrollmentRequests asserts that no deferred enrollment request
// records exist for the end entity. Rejected or never-submitted enrollments
// leave no records behind.
func requireNoEnrollmentRequests(ctx context.Context, t *testing.T, db database.Querier, eeID uuid.UUID) {
	t.Helper()
	records, err := db.SelectEnrollmentRequestsByEndEntityID(ctx, eeID)
	require.NoError(t, err)
	assert.Empty(t, records, "expected no deferred enrollment request records for end entity %s", eeID)
}

func TestApprovalFlow(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, fullSetupWithEnroller, func(t *testing.T, setup *approvalInternalSetup) {
		t.Helper()
		client := setup.client

		caKeyID := cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_RSA_4096)

		// CA cert profile w/ no approval profile
		rootCertProfID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "Testing Root Certificate Profile",
			Description:      "A root certificate profile for testing purposes.",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
			ValidityDuration: durationpb.New(5 * 365 * 24 * time.Hour),
		})

		// Get current user to set as approver
		currentUser := cmn.GetCurrentUser(t, client)

		// Create a single approval profile with the current user as an approver
		approvalProfileID := cmn.ApprovalProfileCreate(t, client, &authPB.ApprovalProfile{
			Name:                 "Test Approval Profile",
			NumApprovalsRequired: 1,
			ApproverUserIds:      []string{currentUser.Id},
		})
		approvalProfileIDStr := approvalProfileID.String()

		caID := cmn.CACreate(t, client, &caPB.CertificateAuthority{
			Name:                 "Test Root CA",
			Description:          "A root certificate authority for testing purposes.",
			KeyId:                new(caKeyID.String()),
			Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
			CertificateProfileId: rootCertProfID.String(),
			ProviderConfig:       cmn.X509AuthorityConfigAny("Test Root CA", 5*time.Minute),
		})

		// End entity certificate profile gated by the approval profile. The
		// Add/Edit gate applies to EE creation and edits; certificate issuance
		// for an existing EE is not approval-gated.
		endEntityCertProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:                              "Approval Test EE Certificate Profile",
			Purpose:                           certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration:                  durationpb.New(1 * time.Hour),
			AddEditEndEntityApprovalProfileId: &approvalProfileIDStr,
		})

		// createGatedEE creates an end entity against the approval-gated
		// certificate profile. The EE row is not persisted until the resulting
		// RESOURCE_END_ENTITY work item is approved.
		createGatedEE := func(t *testing.T, loginID string) uuid.UUID {
			t.Helper()
			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          fmt.Sprintf("Approval Test EE Profile %s", loginID),
				DefaultCertificateProfileId:   new(endEntityCertProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
				AllowedRequests:               1,
			})
			eeProfileIDStr := eeProfileID.String()
			return cmn.EECreate(t, client, &eePB.EndEntity{
				LoginId:                loginID,
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   endEntityCertProfileID.String(),
				CertificateAuthorityId: caID.String(),
			})
		}

		enrollExisting := func(t *testing.T, eeID uuid.UUID, csr []byte) *enrollPB.EnrollmentResponse {
			t.Helper()
			eeIDStr := eeID.String()
			return cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request:     pkcs10Artifact(csr),
			})
		}

		t.Run("ApprovalFlowFull", func(t *testing.T) {
			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "approval-test-ee"}})
			eeID := createGatedEE(t, "john-tester-123")

			// The EE row is not persisted until the add/edit approval completes.
			resp, _ := cmn.GetEERaw(t, client, eeID)
			assert.Equal(t, 404, resp.StatusCode, "EE should not be persisted before approval")

			// Confirm and approve the pending end entity work item.
			workItemList := cmn.GetPendingWorkItemList(t, client)
			require.Len(t, workItemList.Data, 1)
			wi := workItemList.Data[0]
			assert.Equal(t, authPB.Resource_RESOURCE_END_ENTITY, wi.ResourceType, "enrollment approval should target the end entity")
			assert.Equal(t, eeID, wi.GetResourceIdUUID(), "approval work item should reference the end entity")
			t.Logf("Approving work item %s (type=%s, resource_id=%s): %s", wi.GetIdUUID(), wi.ResourceType, wi.GetResourceIdUUID(), wi.Description)
			cmn.ApproveWorkItem(t, client, wi.GetIdUUID())

			eeResp := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, eeResp.EndEntity.Status, "EE should be NEW after creation approval")
			assert.EqualValues(t, 1, eeResp.EndEntity.RemainingRequests, "profile allowance should be applied on creation")

			// Enrolling an existing EE is not approval-gated; issuance is immediate.
			enrollResp := enrollExisting(t, eeID, csr)
			require.NotNil(t, enrollResp.Certificate, "certificate should be issued once the EE is approved")
			require.NotEmpty(t, enrollResp.Certificate.GetCertificateChain())
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, enrollResp.EndEntity.Status, "EE should be GENERATED after issuance")
			assert.EqualValues(t, 0, enrollResp.EndEntity.RemainingRequests, "issuance should consume the last remaining request")

			cert, err := x509.ParseCertificate(enrollResp.Certificate.GetCertificateChain()[0].GetData())
			require.NoError(t, err)
			require.NotNil(t, cert)
			t.Logf("Certificate issued: CN=%s, NotBefore=%s, NotAfter=%s", cert.Subject.CommonName, cert.NotBefore, cert.NotAfter)

			resp, data := client.Get(t, fmt.Sprintf("/v1/issuance/end-entities/%s/certificates", eeID))
			api.CheckResponse(t, resp, data, 200)
			certsResp := cmn.UnmarshalAnyProto[*endEntityPB.GetEndEntityCertificatesResponse](t, data)
			require.NotEmpty(t, certsResp.Certificates, "should have at least one certificate after approval")

			requireNoEnrollmentRequests(t.Context(), t, setup.db, eeID)
			assert.Empty(t, cmn.GetPendingWorkItemList(t, client).Data)
		})

		t.Run("EnrollAfterApprovalConsumesAllowance", func(t *testing.T) {
			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "approval-reserved-capacity"}})
			eeID := createGatedEE(t, "john-reserved-capacity-123")

			wi := cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
			cmn.ApproveWorkItem(t, client, wi.GetIdUUID())

			eeResp := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, eeResp.EndEntity.Status)
			assert.EqualValues(t, 1, eeResp.EndEntity.RemainingRequests, "request allowance should not be consumed before issuance")

			enrollResp := enrollExisting(t, eeID, csr)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, enrollResp.EndEntity.Status)
			assert.EqualValues(t, 0, enrollResp.EndEntity.RemainingRequests)

			// The single allowed request has been consumed; a second enrollment is rejected.
			eeIDStr := eeID.String()
			resp, data := cmn.CreateEnrollmentForExistingEndEntityRaw(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request:     pkcs10Artifact(csr),
			}, "", "")
			assert.Equal(t, 400, resp.StatusCode, "exhausted request allowance should reject the enrollment")
			assert.Contains(t, string(data), `"code":9`)

			eeResp = cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, eeResp.EndEntity.Status)
			assert.EqualValues(t, 0, eeResp.EndEntity.RemainingRequests)
		})

		t.Run("CreateAndEnrollInOneRequestRespectsApprovalFlow", func(t *testing.T) {
			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          "Approval Test EE Profile One Shot",
				DefaultCertificateProfileId:   new(endEntityCertProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
				AllowedRequests:               1,
			})
			eeProfileIDStr := eeProfileID.String()

			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "approval-create-and-enroll"}})
			enrollResp := cmn.CreateEnrollmentWithEndEntity(t, client, &enrollPB.EnrollmentRequest{
				Request: pkcs10Artifact(csr),
			}, &eePB.EndEntity{
				LoginId:                "approval-one-shot-user",
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   endEntityCertProfileID.String(),
				CertificateAuthorityId: caID.String(),
			})

			eeID := enrollResp.EndEntity.GetIdUUID()
			require.NotEqual(t, uuid.Nil, eeID)
			assert.Nil(t, enrollResp.Certificate, "approval-gated create-and-enroll should not issue immediately")
			assert.NotEmpty(t, enrollResp.GetRequestId(), "approval deferral returns the work item id as the request handle")
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_WAITING_FOR_APPROVAL, enrollResp.EndEntity.Status)

			resp, _ := cmn.GetEERaw(t, client, eeID)
			assert.Equal(t, 404, resp.StatusCode, "one-shot approval flow should not persist the EE row before approval")

			workItemList := cmn.GetPendingWorkItemList(t, client)
			require.Len(t, workItemList.Data, 1)
			assert.Equal(t, authPB.Resource_RESOURCE_END_ENTITY, workItemList.Data[0].ResourceType)
			assert.Equal(t, eeID, workItemList.Data[0].GetResourceIdUUID())
			cmn.ApproveWorkItem(t, client, workItemList.Data[0].GetIdUUID())

			eeResp := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, eeResp.EndEntity.Status, "EE should be created and moved to NEW after approval")
			assert.EqualValues(t, 1, eeResp.EndEntity.RemainingRequests)

			// The deferred request retains the CSR; claiming it by request id
			// issues the certificate without re-enrolling.
			claimResp := cmn.CreateEnrollment(t, client, &enrollPB.EnrollmentRequest{
				RequestId: enrollResp.RequestId,
			})
			require.NotNil(t, claimResp.Certificate, "claiming the deferred request should issue the certificate")
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, claimResp.EndEntity.Status)
			assert.EqualValues(t, 0, claimResp.EndEntity.RemainingRequests)

			records, err := setup.db.SelectEnrollmentRequestsByEndEntityID(t.Context(), eeID)
			require.NoError(t, err)
			require.Len(t, records, 1, "the approved enrollment should leave one issued request record")
			assert.EqualValues(t, enrollPB.EnrollmentRequestStatus_ENROLLMENT_REQUEST_STATUS_ISSUED, records[0].Status)
			assert.Empty(t, cmn.GetPendingWorkItemList(t, client).Data)
		})

		t.Run("RejectCreateAndEnrollInOneRequestDoesNotPersistEE", func(t *testing.T) {
			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          "Approval Test EE Profile One Shot Reject",
				DefaultCertificateProfileId:   new(endEntityCertProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
				AllowedRequests:               1,
			})
			eeProfileIDStr := eeProfileID.String()

			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "approval-create-and-enroll-reject"}})
			enrollResp := cmn.CreateEnrollmentWithEndEntity(t, client, &enrollPB.EnrollmentRequest{
				Request: pkcs10Artifact(csr),
			}, &eePB.EndEntity{
				LoginId:                "approval-one-shot-user-reject",
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   endEntityCertProfileID.String(),
				CertificateAuthorityId: caID.String(),
			})

			eeID := enrollResp.EndEntity.GetIdUUID()
			require.NotEqual(t, uuid.Nil, eeID)
			wi := cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
			cmn.RejectWorkItem(t, client, wi.GetIdUUID())

			resp, _ := cmn.GetEERaw(t, client, eeID)
			assert.Equal(t, 404, resp.StatusCode, "rejected one-shot approval flow should not leave behind a persisted EE row")

			requireNoEnrollmentRequests(t.Context(), t, setup.db, eeID)
			assert.Empty(t, cmn.GetPendingWorkItemList(t, client).Data)
		})

		t.Run("RejectEndEntityCreateApprovalLeavesNoEndEntity", func(t *testing.T) {
			eeID := createGatedEE(t, "john-reject-new-123")

			wi := cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
			assert.Equal(t, authPB.Resource_RESOURCE_END_ENTITY, wi.ResourceType)
			cmn.RejectWorkItem(t, client, wi.GetIdUUID())

			resp, _ := cmn.GetEERaw(t, client, eeID)
			assert.Equal(t, 404, resp.StatusCode, "rejected end entity creation should not persist an EE row")

			requireNoEnrollmentRequests(t.Context(), t, setup.db, eeID)
			assert.Empty(t, cmn.GetPendingWorkItemList(t, client).Data)
		})

		t.Run("RejectedApprovalAllowsFreshEnrollmentTarget", func(t *testing.T) {
			initialCSR, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "approval-reset-after-reject-initial"}})
			eeID := createGatedEE(t, "john-reset-reject-123")

			wi := cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
			assert.Equal(t, authPB.Resource_RESOURCE_END_ENTITY, wi.ResourceType)
			cmn.RejectWorkItem(t, client, wi.GetIdUUID())

			resp, _ := cmn.GetEERaw(t, client, eeID)
			assert.Equal(t, 404, resp.StatusCode, "rejected creation should leave no EE row behind")

			// A fresh create produces a fresh work item; approving it persists the EE.
			retryEEID := createGatedEE(t, "john-reset-reject-123-retry")
			wi = cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, retryEEID)
			assert.Equal(t, authPB.Resource_RESOURCE_END_ENTITY, wi.ResourceType)
			cmn.ApproveWorkItem(t, client, wi.GetIdUUID())

			eeResp := cmn.GetEE(t, client, retryEEID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, eeResp.EndEntity.Status)
			assert.EqualValues(t, 1, eeResp.EndEntity.RemainingRequests)

			enrollResp := enrollExisting(t, retryEEID, initialCSR)
			require.NotNil(t, enrollResp.Certificate)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, enrollResp.EndEntity.Status)
			assert.EqualValues(t, 0, enrollResp.EndEntity.RemainingRequests)

			requireNoEnrollmentRequests(t.Context(), t, setup.db, retryEEID)
			assert.Empty(t, cmn.GetPendingWorkItemList(t, client).Data)
		})

		t.Run("RenewalWindowBypassesEndEntityApproval", func(t *testing.T) {
			// A dedicated gated cert profile proves the add/edit gate does not
			// block renewal enrollment for an already-generated EE.
			renewalCertProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:                              "Renewal Window Cert Profile",
				Purpose:                           certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration:                  durationpb.New(1 * time.Hour),
				AddEditEndEntityApprovalProfileId: &approvalProfileIDStr,
			})

			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                             "Renewal Window EE Approval Profile",
				DefaultCertificateProfileId:      new(renewalCertProfileID.String()),
				DefaultCertificateAuthorityId:    new(caID.String()),
				AllowedRequests:                  1,
				AllowRenewalBeforeExpirationDays: 2,
			})
			eeProfileIDStr := eeProfileID.String()
			eeID := cmn.EECreate(t, client, &eePB.EndEntity{
				LoginId:                "renewal-window-bypass-ee-approval",
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   renewalCertProfileID.String(),
				CertificateAuthorityId: caID.String(),
			})

			wi := cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
			cmn.ApproveWorkItem(t, client, wi.GetIdUUID())

			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "renewal-window-bypass-ee-approval"}})
			initialResp := enrollExisting(t, eeID, csr)
			require.NotNil(t, initialResp.Certificate)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, initialResp.EndEntity.Status)
			assert.EqualValues(t, 0, initialResp.EndEntity.RemainingRequests)
			assert.Empty(t, cmn.GetPendingWorkItemList(t, client).Data)

			// Re-enrolling inside the renewal window issues a new certificate
			// without creating another end entity approval work item.
			renewResp := enrollExisting(t, eeID, csr)
			require.NotNil(t, renewResp.Certificate)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, renewResp.EndEntity.Status)
			assert.EqualValues(t, 0, renewResp.EndEntity.RemainingRequests)
			assert.Empty(t, cmn.GetPendingWorkItemList(t, client).Data, "renewal window path should not create EE approval work items")
			requireNoEnrollmentRequests(t.Context(), t, setup.db, eeID)
		})
	})
}

// TestRequireImmediateIssuance verifies that enrollment for an existing end
// entity issues immediately (the add/edit approval gate does not defer
// issuance), while an inline create-and-enroll is deferred behind the approval
// work item.
func TestRequireImmediateIssuance(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, fullSetupWithEnroller, func(t *testing.T, setup *approvalInternalSetup) {
		t.Helper()

		client := setup.client
		ctx := superAdminContext(t.Context())

		caID, _, _ := cmn.Bootstrap(t, client)
		currentUser := cmn.GetCurrentUser(t, client)
		approvalProfileID := cmn.ApprovalProfileCreate(t, client, &authPB.ApprovalProfile{
			Name:                 "Require Immediate Issuance Approval Profile",
			NumApprovalsRequired: 1,
			ApproverUserIds:      []string{currentUser.Id},
		})
		approvalProfileIDStr := approvalProfileID.String()

		t.Run("ExistingEndEntityIssuesImmediatelyDespiteApprovalGate", func(t *testing.T) {
			certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:                              "Immediate Issuance EE Cert Profile With Approval",
				Purpose:                           certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration:                  durationpb.New(1 * time.Hour),
				AddEditEndEntityApprovalProfileId: &approvalProfileIDStr,
			})

			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          "Immediate Issuance EE Approval Profile",
				DefaultCertificateProfileId:   new(certProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
				AllowedRequests:               1,
			})
			eeProfileIDStr := eeProfileID.String()
			eeID := cmn.EECreate(t, client, &eePB.EndEntity{
				LoginId:                "immediate-ee-approval",
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   certProfileID.String(),
				CertificateAuthorityId: caID.String(),
			})

			wi := cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
			cmn.ApproveWorkItem(t, client, wi.GetIdUUID())

			eeResp := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, eeResp.EndEntity.Status)

			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "immediate-ee-approval"},
			})

			eeIDStr := eeID.String()
			resp, err := setup.enrollerSvc.Enroll(ctx, &enroller.EnrollRequest{
				Enrollment: &enrollPB.EnrollmentRequest{
					EndEntityId: &eeIDStr,
					Request:     pkcs10Artifact(csr),
				},
			})
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.NotNil(t, resp.Certificate, "existing EE enrollment should issue immediately despite the add/edit gate")
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, resp.EndEntity.Status)
			assert.EqualValues(t, 0, resp.EndEntity.RemainingRequests)
			assert.Empty(t, cmn.GetPendingWorkItemList(t, client).Data)
			requireNoEnrollmentRequests(ctx, t, setup.db, eeID)

			// The issued certificate is also reported through GetEnrollmentStatus.
			statusResp, err := setup.enrollerSvc.GetEnrollmentStatus(ctx, &enroller.GetEnrollmentStatusRequest{
				EndEntityID: eeID.String(),
			})
			require.NoError(t, err)
			require.NotNil(t, statusResp)
			require.NotNil(t, statusResp.Certificate)
		})

		t.Run("InlineEndEntityDefersToApprovalBeforeIssuance", func(t *testing.T) {
			certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:                              "Immediate Issuance Inline Approval Cert Profile",
				Purpose:                           certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration:                  durationpb.New(1 * time.Hour),
				AddEditEndEntityApprovalProfileId: &approvalProfileIDStr,
			})

			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          "Immediate Issuance Inline EE Profile",
				DefaultCertificateProfileId:   new(certProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
				AllowedRequests:               1,
			})
			eeProfileIDStr := eeProfileID.String()

			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "immediate-issuance-inline"},
			})

			// The HTTP enrollment helper fills these defaults; the direct service
			// call needs them set explicitly.
			inlineEE := &eePB.EndEntity{
				LoginId:                "immediate-issuance-cleanup",
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   certProfileID.String(),
				CertificateAuthorityId: caID.String(),
			}
			cmn.EnsureX509EndEntityDefaults(inlineEE)
			resp, err := setup.enrollerSvc.Enroll(ctx, &enroller.EnrollRequest{
				Enrollment: &enrollPB.EnrollmentRequest{
					Request: pkcs10Artifact(csr),
				},
				EndEntity: inlineEE,
			})
			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.Nil(t, resp.Certificate, "inline create-and-enroll should defer to approval instead of issuing")
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_WAITING_FOR_APPROVAL, resp.EndEntity.Status)

			eeID := resp.EndEntity.GetIdUUID()
			require.NotEqual(t, uuid.Nil, eeID)

			eeRawResp, _ := cmn.GetEERaw(t, client, eeID)
			assert.Equal(t, 404, eeRawResp.StatusCode, "inline EE should not persist before approval")

			wi := cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
			cmn.ApproveWorkItem(t, client, wi.GetIdUUID())

			eeResp := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, eeResp.EndEntity.Status)

			// The deferred request retains the CSR; claim it by request id
			// instead of presenting the CSR again.
			pickupResp, err := setup.enrollerSvc.Enroll(ctx, &enroller.EnrollRequest{
				Enrollment: &enrollPB.EnrollmentRequest{
					RequestId: resp.RequestId,
				},
			})
			require.NoError(t, err)
			require.NotNil(t, pickupResp)
			require.NotNil(t, pickupResp.Certificate)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, pickupResp.EndEntity.Status)

			assert.Empty(t, cmn.GetPendingWorkItemList(t, client).Data)
			records, err := setup.db.SelectEnrollmentRequestsByEndEntityID(ctx, eeID)
			require.NoError(t, err)
			require.Len(t, records, 1, "the approved enrollment should leave one issued request record")
			assert.EqualValues(t, enrollPB.EnrollmentRequestStatus_ENROLLMENT_REQUEST_STATUS_ISSUED, records[0].Status)
		})

		t.Run("ApprovedClaimResolvesLinkedRequestRecord", func(t *testing.T) {
			certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:                              "Linked Record Approval Cert Profile",
				Purpose:                           certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration:                  durationpb.New(1 * time.Hour),
				AddEditEndEntityApprovalProfileId: &approvalProfileIDStr,
			})

			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          "Approval Test EE Profile Linked Record",
				DefaultCertificateProfileId:   new(certProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
				AllowedRequests:               2,
			})
			eeProfileIDStr := eeProfileID.String()

			approvedCSR, _ := cmn.CreateCSR(t, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "approval-linked-csr"},
			})
			inlineEE := &eePB.EndEntity{
				LoginId:                "approval-linked-user",
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   certProfileID.String(),
				CertificateAuthorityId: caID.String(),
			}
			cmn.EnsureX509EndEntityDefaults(inlineEE)
			resp, err := setup.enrollerSvc.Enroll(ctx, &enroller.EnrollRequest{
				Enrollment: &enrollPB.EnrollmentRequest{
					Request: pkcs10Artifact(approvedCSR),
				},
				EndEntity: inlineEE,
			})
			require.NoError(t, err)
			require.Nil(t, resp.Certificate)
			require.NotNil(t, resp.RequestId)
			eeID := resp.EndEntity.GetIdUUID()

			wi := cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
			workItemID := wi.GetIdUUID()
			assert.Equal(t, workItemID.String(), resp.GetRequestId(), "deferral returns the work item ID as the request handle")
			cmn.ApproveWorkItem(t, client, workItemID)

			// Approval persisted a pending record linked to the work item.
			records, err := setup.db.SelectEnrollmentRequestsByEndEntityID(ctx, eeID)
			require.NoError(t, err)
			require.Len(t, records, 1)
			linkedID := records[0].ID
			require.True(t, records[0].WorkItemID.Valid)
			assert.Equal(t, workItemID, records[0].WorkItemID.UUID)

			// An unrelated pending request lingers for the same end entity; it
			// must not shadow the record approved through the work item.
			staleCSR, _ := cmn.CreateCSR(t, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "stale-pending-csr"},
			})
			_, err = setup.db.InsertEnrollmentRequest(ctx, sqlDB.InsertEnrollmentRequestParams{
				ID:            uuid.Must(uuid.NewV7()),
				EndEntityID:   eeID,
				Status:        int64(enrollPB.EnrollmentRequestStatus_ENROLLMENT_REQUEST_STATUS_PENDING),
				RequestFormat: "pkcs10-der",
				RequestData:   staleCSR,
				Protocol:      int64(certPB.IssuingProtocol_ISSUING_PROTOCOL_API),
			})
			require.NoError(t, err)

			// Status by work item ID resolves to the linked record, not the
			// newest pending record for the EE.
			statusResp, err := setup.enrollerSvc.GetEnrollmentStatus(ctx, &enroller.GetEnrollmentStatusRequest{
				RequestID: workItemID.String(),
			})
			require.NoError(t, err)
			assert.Equal(t, linkedID.String(), statusResp.GetRequestId(), "work item status should return the linked request record")

			// Claiming via the work item ID issues the approved CSR, not the
			// stale pending request.
			pickupResp, err := setup.enrollerSvc.Enroll(ctx, &enroller.EnrollRequest{
				Enrollment: &enrollPB.EnrollmentRequest{
					RequestId: new(workItemID.String()),
				},
			})
			require.NoError(t, err)
			require.NotNil(t, pickupResp.Certificate, "claiming the approved request should issue its certificate")
			cert, err := x509.ParseCertificate(pickupResp.Certificate.GetCertificateChain()[0].GetData())
			require.NoError(t, err)
			assert.Equal(t, "approval-linked-csr", cert.Subject.CommonName)

			// The linked record is fulfilled; the stale record stays pending.
			records, err = setup.db.SelectEnrollmentRequestsByEndEntityID(ctx, eeID)
			require.NoError(t, err)
			require.Len(t, records, 2)
			var linked, stale sqlDB.EnrollmentRequest
			for _, r := range records {
				if r.ID == linkedID {
					linked = r
				} else {
					stale = r
				}
			}
			assert.EqualValues(t, enrollPB.EnrollmentRequestStatus_ENROLLMENT_REQUEST_STATUS_ISSUED, linked.Status)
			assert.EqualValues(t, enrollPB.EnrollmentRequestStatus_ENROLLMENT_REQUEST_STATUS_PENDING, stale.Status)
		})

		t.Run("RejectedInlineApprovalLeavesNoEndEntity", func(t *testing.T) {
			certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:                              "Immediate Issuance Reject Cert Profile",
				Purpose:                           certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration:                  durationpb.New(1 * time.Hour),
				AddEditEndEntityApprovalProfileId: &approvalProfileIDStr,
			})

			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          "Immediate Issuance Reject EE Profile",
				DefaultCertificateProfileId:   new(certProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
				AllowedRequests:               1,
			})
			eeProfileIDStr := eeProfileID.String()

			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "immediate-issuance-reject"},
			})

			inlineEE := &eePB.EndEntity{
				LoginId:                "immediate-issuance-reject",
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   certProfileID.String(),
				CertificateAuthorityId: caID.String(),
			}
			cmn.EnsureX509EndEntityDefaults(inlineEE)
			resp, err := setup.enrollerSvc.Enroll(ctx, &enroller.EnrollRequest{
				Enrollment: &enrollPB.EnrollmentRequest{
					Request: pkcs10Artifact(csr),
				},
				EndEntity: inlineEE,
			})
			require.NoError(t, err)
			require.NotNil(t, resp)
			eeID := resp.EndEntity.GetIdUUID()

			wi := cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
			cmn.RejectWorkItem(t, client, wi.GetIdUUID())

			eeRawResp, _ := cmn.GetEERaw(t, client, eeID)
			assert.Equal(t, 404, eeRawResp.StatusCode, "rejected inline enrollment should not persist the EE")
			assert.Empty(t, cmn.GetPendingWorkItemList(t, client).Data)
			requireNoEnrollmentRequests(ctx, t, setup.db, eeID)
		})
	})
}

// TestAutoResetGeneratedEndEntity verifies that a GENERATED end entity cannot
// re-enroll outside its renewal window, and that an admin status reset (itself
// approval-gated) reopens the end entity for a new enrollment.
func TestAutoResetGeneratedEndEntity(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, fullSetupWithEnroller, func(t *testing.T, setup *approvalInternalSetup) {
		t.Helper()

		client := setup.client
		ctx := superAdminContext(t.Context())
		caID, _, _ := cmn.Bootstrap(t, client)
		currentUser := cmn.GetCurrentUser(t, client)

		csrFor := func(commonName string) []byte {
			t.Helper()
			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: commonName},
			})
			return csr
		}

		enrollExisting := func(t *testing.T, eeID uuid.UUID, csr []byte) *enrollPB.EnrollmentResponse {
			t.Helper()
			eeIDStr := eeID.String()
			resp, err := setup.enrollerSvc.Enroll(ctx, &enroller.EnrollRequest{
				Enrollment: &enrollPB.EnrollmentRequest{
					EndEntityId: &eeIDStr,
					Request:     pkcs10Artifact(csr),
				},
			})
			require.NoError(t, err)
			require.NotNil(t, resp)
			return resp
		}

		t.Run("ReopensGeneratedEndEntityWithoutApproval", func(t *testing.T) {
			certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:             "Auto Reset No Approval Cert Profile",
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration: durationpb.New(1 * time.Hour),
			})

			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          "Auto Reset No Approval EE Profile",
				DefaultCertificateProfileId:   new(certProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
				AllowedRequests:               1,
			})
			eeProfileIDStr := eeProfileID.String()
			eeID := cmn.EECreate(t, client, &eePB.EndEntity{
				LoginId:                "auto-reset-no-approval",
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   certProfileID.String(),
				CertificateAuthorityId: caID.String(),
			})

			initialResp := enrollExisting(t, eeID, csrFor("auto-reset-no-approval"))
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, initialResp.EndEntity.Status)
			assert.EqualValues(t, 0, initialResp.EndEntity.RemainingRequests)
			require.NotNil(t, initialResp.Certificate)

			// A GENERATED EE cannot enroll again outside the renewal window.
			eeIDStr := eeID.String()
			resp, err := setup.enrollerSvc.Enroll(ctx, &enroller.EnrollRequest{
				Enrollment: &enrollPB.EnrollmentRequest{
					EndEntityId: &eeIDStr,
					Request:     pkcs10Artifact(csrFor("auto-reset-no-approval-retry")),
				},
			})
			require.Nil(t, resp)
			require.Error(t, err)

			// An admin reset to NEW restores the allowance and permits re-enrollment.
			cmn.EEPartialUpdate(t, client, eeID, &eePB.EndEntity{
				Status: eePB.EndEntityStatus_END_ENTITY_STATUS_NEW,
			})
			// the read can land on a peer replica whose store cache learns
			// of the write through pulse invalidation - allow it to converge
			var resetEE *endEntityPB.GetEndEntityResponse
			require.Eventually(t, func() bool {
				resetEE = cmn.GetEE(t, client, eeID)
				return resetEE.EndEntity.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_NEW &&
					assert.ObjectsAreEqualValues(1, resetEE.EndEntity.RemainingRequests)
			}, 10*time.Second, 50*time.Millisecond)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, resetEE.EndEntity.Status)
			assert.EqualValues(t, 1, resetEE.EndEntity.RemainingRequests)

			retryResp := enrollExisting(t, eeID, csrFor("auto-reset-no-approval-retry"))
			require.NotNil(t, retryResp.Certificate)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, retryResp.EndEntity.Status)
			assert.EqualValues(t, 0, retryResp.EndEntity.RemainingRequests)

			finalEE := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, finalEE.EndEntity.Status)
			assert.EqualValues(t, 0, finalEE.EndEntity.RemainingRequests)
			requireNoEnrollmentRequests(ctx, t, setup.db, eeID)
		})

		t.Run("PendingApprovalBlocksGeneratedReset", func(t *testing.T) {
			approvalProfileID := cmn.ApprovalProfileCreate(t, client, &authPB.ApprovalProfile{
				Name:                 "Auto Reset Approval Profile",
				NumApprovalsRequired: 1,
				ApproverUserIds:      []string{currentUser.Id},
			})
			approvalProfileIDStr := approvalProfileID.String()

			certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:                              "Auto Reset Approval Cert Profile",
				Purpose:                           certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration:                  durationpb.New(1 * time.Hour),
				AddEditEndEntityApprovalProfileId: &approvalProfileIDStr,
			})

			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          "Auto Reset Approval EE Profile",
				DefaultCertificateProfileId:   new(certProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
				AllowedRequests:               1,
			})
			eeProfileIDStr := eeProfileID.String()
			eeID := cmn.EECreate(t, client, &eePB.EndEntity{
				LoginId:                "auto-reset-with-approval",
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   certProfileID.String(),
				CertificateAuthorityId: caID.String(),
			})

			// The gated EE create produces a work item; approve it to persist the EE.
			wi := cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
			cmn.ApproveWorkItem(t, client, wi.GetIdUUID())

			initialResp := enrollExisting(t, eeID, csrFor("auto-reset-with-approval"))
			require.NotNil(t, initialResp.Certificate)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, initialResp.EndEntity.Status)
			assert.EqualValues(t, 0, initialResp.EndEntity.RemainingRequests)

			// The status reset is gated by the add/edit approval profile; the
			// mutation is deferred to a work item and the EE stays GENERATED
			// while the approval is pending.
			cmn.EEPartialUpdate(t, client, eeID, &eePB.EndEntity{
				Status: eePB.EndEntityStatus_END_ENTITY_STATUS_NEW,
			})
			pendingEE := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, pendingEE.EndEntity.Status)
			assert.EqualValues(t, 0, pendingEE.EndEntity.RemainingRequests)

			wi = cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
			cmn.RejectWorkItem(t, client, wi.GetIdUUID())

			rejectedEE := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, rejectedEE.EndEntity.Status, "rejected status reset should leave the EE GENERATED")
			assert.EqualValues(t, 0, rejectedEE.EndEntity.RemainingRequests)

			// Submitting the same gated reset again and approving it must apply
			// the deferred update: the EE flips back to NEW.
			cmn.EEPartialUpdate(t, client, eeID, &eePB.EndEntity{
				Status: eePB.EndEntityStatus_END_ENTITY_STATUS_NEW,
			})
			pendingEE = cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, pendingEE.EndEntity.Status)

			wi = cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
			cmn.ApproveWorkItem(t, client, wi.GetIdUUID())

			// the approval lands on a peer replica whose store cache learns
			// of the write through pulse invalidation - allow it to converge
			var approvedEE *endEntityPB.GetEndEntityResponse
			require.Eventually(t, func() bool {
				approvedEE = cmn.GetEE(t, client, eeID)
				return approvedEE.EndEntity.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_NEW
			}, 10*time.Second, 50*time.Millisecond)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, approvedEE.EndEntity.Status, "approved status reset should apply the deferred update")
			assert.Empty(t, cmn.GetPendingWorkItemList(t, client).Data)
			requireNoEnrollmentRequests(ctx, t, setup.db, eeID)
		})
	})
}
