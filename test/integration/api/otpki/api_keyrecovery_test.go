package otpki_test

import (
	"crypto/ecdsa"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	endEntityPB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/durationpb"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// TestKeyRecoveryLifecycle exercises the competitor-style key recovery flow end to
// end: profile-driven key recoverability, server-side key generation with
// archival, marking for recovery (immediate and approval-gated), claiming the
// archived key through enrollment, recovery data management, and export.
func TestKeyRecoveryLifecycle(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)

		certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "KR Test Certificate Profile",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "KR Test EE Profile",
			DefaultCertificateProfileId:   new(certProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
			AllowedRequests:               3,
			UseKeyRecoverable:             true,
			KeyRecoverable:                true,
		})
		eeProfileIDStr := eeProfileID.String()

		eeID := cmn.EECreate(t, client, &eePB.EndEntity{
			LoginId:                "kr-ee-1",
			Password:               "eepassword",
			EndEntityProfileId:     eeProfileIDStr,
			CertificateProfileId:   certProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})
		eeIDStr := eeID.String()

		ee := cmn.GetEE(t, client, eeID).EndEntity
		assert.True(t, ee.KeyRecoverable, "profile default should mark the EE key recoverable")

		// Enroll with server-side key generation; the keystore carries the
		// generated private key plus the issued certificate chain.
		enrollResp := cmn.CreateEnrollmentForExistingEndEntityWithLogin(t, client, &enrollPB.EnrollmentRequest{
			ServerKeyGeneration: &enrollPB.ServerKeyGeneration{
				KeyType:          keyPB.KeyType_KEY_TYPE_ECDSA_P256,
				KeystoreFormat:   enrollPB.KeystoreFormat_KEYSTORE_FORMAT_PKCS12,
				KeystorePassword: "storepass",
			},
		}, "kr-ee-1", "eepassword")
		require.NotNil(t, enrollResp.Certificate, "server keygen enrollment should issue a certificate")
		require.NotNil(t, enrollResp.Keystore, "server keygen enrollment should return a keystore")
		assert.Equal(t, "pkcs12", enrollResp.Keystore.Format)

		issuedKey, issuedCert, _, err := pkcs12.DecodeChain(enrollResp.Keystore.Data, "storepass")
		require.NoError(t, err, "returned keystore should decode")
		require.IsType(t, &ecdsa.PrivateKey{}, issuedKey)
		issuedLeaf, err := x509.ParseCertificate(enrollResp.Certificate.GetCertificateChain()[0].GetData())
		require.NoError(t, err)
		assert.Equal(t, issuedLeaf.Raw, issuedCert.Raw, "keystore leaf should be the issued certificate")
		issuedPrivateKey, issuedPrivateKeyOK := issuedKey.(*ecdsa.PrivateKey)
		if !issuedPrivateKeyOK {
			t.Fatal("expected *ecdsa.PrivateKey")
		}
		leafPublicKey, leafPublicKeyOK := issuedLeaf.PublicKey.(*ecdsa.PublicKey)
		if !leafPublicKeyOK {
			t.Fatal("expected *ecdsa.PublicKey")
		}
		assert.True(t, issuedPrivateKey.PublicKey.Equal(leafPublicKey), "keystore key should match the issued certificate")

		// The archived key is listed as metadata only — key material stripped.
		resp, data := client.Get(t, fmt.Sprintf("/v1/issuance/end-entities/%s/key-recovery-data", eeID))
		api.CheckResponse(t, resp, data, 200)
		listResp := cmn.UnmarshalAnyProto[*endEntityPB.GetEndEntityKeyRecoveryDataListResponse](t, data)
		require.Len(t, listResp.Data, 1, "issued key should be archived")
		recoveryDataID := listResp.Data[0].Id
		assert.Equal(t, eeIDStr, listResp.Data[0].EndEntityId)
		assert.Empty(t, listResp.Data[0].KeyData, "list must not return key material")
		assert.Equal(t, enrollResp.Certificate.GetId(), listResp.Data[0].GetCertificateId())

		// Marking transitions the EE to KEY_RECOVERY (no approval configured).
		resp, data = client.Post(t, fmt.Sprintf("/v1/issuance/end-entities/%s/key-recovery", eeID), nil)
		api.CheckResponse(t, resp, data, 200)
		markResp := cmn.UnmarshalAnyProto[*endEntityPB.MarkEndEntityForKeyRecoveryResponse](t, data)
		assert.False(t, markResp.GetWorkItemIdUUID().Valid, "mark without an approval profile applies immediately")
		ee = cmn.GetEE(t, client, eeID).EndEntity
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_KEY_RECOVERY, ee.Status)

		// Normal enrollment is rejected while marked for recovery.
		resp, _ = cmn.CreateEnrollmentForExistingEndEntityRaw(t, client, &enrollPB.EnrollmentRequest{
			Request: pkcs10Artifact(mustCSR(t)),
		}, "kr-ee-1", "eepassword")
		assert.NotEqual(t, http.StatusOK, resp.StatusCode, "normal enrollment should be rejected while marked for recovery")

		// Claim the archived key: enrollment with key_recovery returns a
		// keystore holding the same key, and the EE returns to GENERATED.
		claimResp := cmn.CreateEnrollmentForExistingEndEntityWithLogin(t, client, &enrollPB.EnrollmentRequest{
			KeyRecovery: &enrollPB.KeyRecovery{
				KeystoreFormat:   enrollPB.KeystoreFormat_KEYSTORE_FORMAT_PKCS12,
				KeystorePassword: "storepass",
			},
		}, "kr-ee-1", "eepassword")
		require.NotNil(t, claimResp.Keystore, "recovery claim should return a keystore")
		recoveredKey, recoveredCert, _, err := pkcs12.DecodeChain(claimResp.Keystore.Data, "storepass")
		require.NoError(t, err)
		archivedPrivateKey, archivedPrivateKeyOK := issuedKey.(*ecdsa.PrivateKey)
		if !archivedPrivateKeyOK {
			t.Fatal("expected *ecdsa.PrivateKey")
		}
		recoveredPrivateKey, recoveredPrivateKeyOK := recoveredKey.(*ecdsa.PrivateKey)
		if !recoveredPrivateKeyOK {
			t.Fatal("expected *ecdsa.PrivateKey")
		}
		assert.True(t, archivedPrivateKey.Equal(recoveredPrivateKey), "recovered key should be the archived key")
		assert.Equal(t, issuedCert.Raw, recoveredCert.Raw, "recovered keystore should pair the key with its certificate")
		ee = cmn.GetEE(t, client, eeID).EndEntity
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, ee.Status, "a successful claim returns the EE to GENERATED")

		// Delete the archived key material.
		resp, data = client.Delete(t, fmt.Sprintf("/v1/issuance/end-entities/%s/key-recovery-data/%s", eeID, recoveryDataID), nil)
		api.CheckResponse(t, resp, data, 200)
		resp, data = client.Get(t, fmt.Sprintf("/v1/issuance/end-entities/%s/key-recovery-data", eeID))
		api.CheckResponse(t, resp, data, 200)
		listResp = cmn.UnmarshalAnyProto[*endEntityPB.GetEndEntityKeyRecoveryDataListResponse](t, data)
		assert.Empty(t, listResp.Data)
	})
}

// TestKeyRecoveryApproval exercises the approval-gated mark flow and the
// update-path guard that prevents bypassing it.
func TestKeyRecoveryApproval(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)
		currentUser := cmn.GetCurrentUser(t, client)

		approvalProfileID := cmn.ApprovalProfileCreate(t, client, &authPB.ApprovalProfile{
			Name:                 "KR Approval Profile",
			NumApprovalsRequired: 1,
			ApproverUserIds:      []string{currentUser.Id},
		})
		approvalProfileIDStr := approvalProfileID.String()

		certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:                         "KR Approval Cert Profile",
			Purpose:                      certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration:             durationpb.New(1 * time.Hour),
			KeyRecoveryApprovalProfileId: &approvalProfileIDStr,
		})
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "KR Approval EE Profile",
			DefaultCertificateProfileId:   new(certProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
			AllowedRequests:               3,
			UseKeyRecoverable:             true,
			KeyRecoverable:                true,
		})
		eeID := cmn.EECreate(t, client, &eePB.EndEntity{
			LoginId:                "kr-ee-2",
			Password:               "eepassword",
			EndEntityProfileId:     eeProfileID.String(),
			CertificateProfileId:   certProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})

		// A direct status update to KEY_RECOVERY must not bypass the approval.
		resp, _ := cmn.EEPartialUpdateRaw(t, client, eeID, &eePB.EndEntity{
			Status: eePB.EndEntityStatus_END_ENTITY_STATUS_KEY_RECOVERY,
		})
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "status update must not mark for key recovery")

		// Marking queues a work item; the EE stays NEW until approval.
		resp, data := client.Post(t, fmt.Sprintf("/v1/issuance/end-entities/%s/key-recovery", eeID), nil)
		api.CheckResponse(t, resp, data, 200)
		markResp := cmn.UnmarshalAnyProto[*endEntityPB.MarkEndEntityForKeyRecoveryResponse](t, data)
		require.True(t, markResp.GetWorkItemIdUUID().Valid, "mark should queue a work item when a key recovery approval profile is configured")
		ee := cmn.GetEE(t, client, eeID).EndEntity
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, ee.Status, "EE should remain NEW while approval is pending")

		wi := cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
		cmn.ApproveWorkItem(t, client, wi.GetIdUUID())

		ee = cmn.GetEE(t, client, eeID).EndEntity
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_KEY_RECOVERY, ee.Status, "approval should mark the EE for key recovery")

		// Unmarking is approval-gated too.
		resp, data = client.Delete(t, fmt.Sprintf("/v1/issuance/end-entities/%s/key-recovery", eeID), nil)
		api.CheckResponse(t, resp, data, 200)
		unmarkResp := cmn.UnmarshalAnyProto[*endEntityPB.UnmarkEndEntityForKeyRecoveryResponse](t, data)
		require.True(t, unmarkResp.GetWorkItemIdUUID().Valid, "unmark should queue a work item")
		ee = cmn.GetEE(t, client, eeID).EndEntity
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_KEY_RECOVERY, ee.Status, "EE should remain marked while unmark approval is pending")

		wi = cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_END_ENTITY, eeID)
		cmn.ApproveWorkItem(t, client, wi.GetIdUUID())
		ee = cmn.GetEE(t, client, eeID).EndEntity
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, ee.Status, "approved unmark returns the EE to NEW")
	})
}

// TestKeyRecoveryExport verifies archived keys participate in EE export.
func TestKeyRecoveryExport(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)

		certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "KR Export Cert Profile",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "KR Export EE Profile",
			DefaultCertificateProfileId:   new(certProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
			AllowedRequests:               1,
			UseKeyRecoverable:             true,
			KeyRecoverable:                true,
		})
		eeID := cmn.EECreate(t, client, &eePB.EndEntity{
			LoginId:                "kr-ee-3",
			Password:               "eepassword",
			EndEntityProfileId:     eeProfileID.String(),
			CertificateProfileId:   certProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})

		enrollResp := cmn.CreateEnrollmentForExistingEndEntityWithLogin(t, client, &enrollPB.EnrollmentRequest{
			ServerKeyGeneration: &enrollPB.ServerKeyGeneration{
				KeyType:        keyPB.KeyType_KEY_TYPE_ECDSA_P256,
				KeystoreFormat: enrollPB.KeystoreFormat_KEYSTORE_FORMAT_PEM,
			},
		}, "kr-ee-3", "eepassword")
		require.NotNil(t, enrollResp.Certificate)

		exported := cmn.ExportData(t, client)
		var found bool
		for _, kd := range exported.EndEntityKeyRecoveryData {
			if kd.GetEndEntityIdUUID() == eeID {
				found = true
				assert.NotEmpty(t, kd.KeyData, "export should carry decrypted PKCS#8 material")
				_, err := x509.ParsePKCS8PrivateKey(kd.KeyData)
				require.NoError(t, err, "exported key data should be PKCS#8")
			}
		}
		assert.True(t, found, "export should include the archived key for the EE")
	})
}

// TestKeyRecoveryInlineServerKeygen is a regression test for inline
// end-entity creation combined with server-side key generation and no
// request artifact: the Add/Edit must not short-circuit issuance — the
// generated key becomes the request artifact, a certificate is issued, and
// the keystore is returned.
func TestKeyRecoveryInlineServerKeygen(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)

		certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "KR Inline Cert Profile",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "KR Inline EE Profile",
			DefaultCertificateProfileId:   new(certProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
			AllowedRequests:               1,
			UseKeyRecoverable:             true,
			KeyRecoverable:                true,
		})

		enrollResp := cmn.CreateEnrollmentWithEndEntity(t, client, &enrollPB.EnrollmentRequest{
			ServerKeyGeneration: &enrollPB.ServerKeyGeneration{
				KeyType:          keyPB.KeyType_KEY_TYPE_ECDSA_P256,
				KeystoreFormat:   enrollPB.KeystoreFormat_KEYSTORE_FORMAT_PKCS12,
				KeystorePassword: "storepass",
			},
		}, &eePB.EndEntity{
			LoginId:                "kr-ee-4",
			Password:               "eepassword",
			EndEntityProfileId:     eeProfileID.String(),
			CertificateProfileId:   certProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})
		require.NotNil(t, enrollResp.Certificate, "inline server keygen should issue a certificate")
		require.NotNil(t, enrollResp.Keystore, "inline server keygen should return a keystore")

		issuedKey, issuedCert, _, err := pkcs12.DecodeChain(enrollResp.Keystore.Data, "storepass")
		require.NoError(t, err, "returned keystore should decode")
		issuedPrivateKey, issuedPrivateKeyOK := issuedKey.(*ecdsa.PrivateKey)
		if !issuedPrivateKeyOK {
			t.Fatal("expected *ecdsa.PrivateKey")
		}
		certificatePublicKey, certificatePublicKeyOK := issuedCert.PublicKey.(*ecdsa.PublicKey)
		if !certificatePublicKeyOK {
			t.Fatal("expected *ecdsa.PublicKey")
		}
		assert.True(t, issuedPrivateKey.PublicKey.Equal(certificatePublicKey), "keystore key should match the issued certificate")

		// Non-default key types (large RSA, post-quantum) work end to end too.
		for i, kt := range []keyPB.KeyType{keyPB.KeyType_KEY_TYPE_RSA_4096, keyPB.KeyType_KEY_TYPE_MLDSA_44} {
			resp := cmn.CreateEnrollmentWithEndEntity(t, client, &enrollPB.EnrollmentRequest{
				ServerKeyGeneration: &enrollPB.ServerKeyGeneration{
					KeyType:          kt,
					KeystoreFormat:   enrollPB.KeystoreFormat_KEYSTORE_FORMAT_PKCS12,
					KeystorePassword: "storepass",
				},
			}, &eePB.EndEntity{
				LoginId:                fmt.Sprintf("kr-ee-kt-%d", i),
				Password:               "eepassword",
				EndEntityProfileId:     eeProfileID.String(),
				CertificateProfileId:   certProfileID.String(),
				CertificateAuthorityId: caID.String(),
			})
			require.NotNil(t, resp.Certificate, "%s should issue", kt)
			require.NotNil(t, resp.Keystore, "%s should return a keystore", kt)
			recoveredKey, recoveredCert, _, err := pkcs12.DecodeChain(resp.Keystore.Data, "storepass")
			require.NoError(t, err, "%s keystore should decode", kt)
			assert.Equal(t, resp.Certificate.GetCertificateChain()[0].GetData(), recoveredCert.Raw)
			assert.NotNil(t, recoveredKey)
		}

		// The generated key was archived because the EE is key recoverable.
		eeID := enrollResp.EndEntity.GetIdUUID()
		resp, data := client.Get(t, fmt.Sprintf("/v1/issuance/end-entities/%s/key-recovery-data", eeID))
		api.CheckResponse(t, resp, data, 200)
		listResp := cmn.UnmarshalAnyProto[*endEntityPB.GetEndEntityKeyRecoveryDataListResponse](t, data)
		require.Len(t, listResp.Data, 1, "inline server keygen should archive the key for a recoverable EE")
		assert.Equal(t, enrollResp.Certificate.GetId(), listResp.Data[0].GetCertificateId())
	})
}

func mustCSR(t *testing.T) []byte {
	t.Helper()
	csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{})
	return csr
}
