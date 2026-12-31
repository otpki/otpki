package otpki_test

import (
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/otpki/iogo/crypto/x509"

	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	x509v1 "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	certificatev1 "github.com/otpki/otpki/gen/otpki/public/issuance/certificate/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/durationpb"
)

// Test revoking issued and external certs
func TestRevocation(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, caKeyID, _ := cmn.Bootstrap(t, client)
		waitForTaskGenCrl(t, client, caID)
		// Profiles
		caProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "DELTA CRL PROFILE TEST CERT PROFILE",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})
		eepID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "DELTA CRL PROFILE TEST EE PROFILE",
			DefaultCertificateProfileId:   new(caProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
		})
		eepIDStr := eepID.String()
		eeID := cmn.EECreate(t, client, &eePB.EndEntity{
			LoginId:                "tacocat",
			EndEntityProfileId:     eepIDStr,
			CertificateProfileId:   caProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})
		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{})
		eeIDStr := eeID.String()
		enrollResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
			EndEntityId: &eeIDStr,
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		})
		cert1, err := x509.ParseCertificate(enrollResp.Certificate.GetCertificateChain()[0].GetData())
		require.NoError(t, err)

		// Revoke cert
		cmn.RevokeEndEntityCertificate(t, client, enrollResp.EndEntity.GetIdUUID(), enrollResp.Certificate.GetIdUUID())

		keyResp := cmn.GetKey(t, client, caKeyID)
		serial, _ := new(big.Int).SetString("123456789000000000", 10)
		cmn.RevokeExternalCertificate(t, client, &certificatev1.RevokeCertificateBySerialRequest{
			CertificateSerialNumber: serial.String(),
			RevocationReasonCode:    strings.ToLower(strings.TrimPrefix(x509v1.RevocationReasonCode_REVOCATION_REASON_CODE_AA_COMPROMISE.String(), "REVOCATION_REASON_CODE_")),
			CertificateAuthorityId:  caID.String(),
			IssuerKeyHash:           keyResp.Key.PublicKeyHash,
		})

		baseCrl := cmn.GenCrlAndParse(t, client, false, caID)

		assert.True(t, slices.ContainsFunc(baseCrl.RevokedCertificateEntries, func(entry x509.RevocationListEntry) bool {
			return entry.SerialNumber.Cmp(serial) == 0
		}), "External cert serial is not in crl as expected")
		assert.True(t, cmn.CheckCertInCRL(baseCrl, cert1), "Cert 1 not in base CRL")
	})
}

func TestCertificateRevocationApproval(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		approver := cmn.GetCurrentUser(t, client)
		newApprovalProfile := func(name string) string {
			return cmn.ApprovalProfileCreate(t, client, &authPB.ApprovalProfile{
				Name: name, NumApprovalsRequired: 1, ApproverUserIds: []string{approver.Id},
			}).String()
		}
		caApproval := newApprovalProfile("CA Revocation Approval")
		certApproval := newApprovalProfile("Certificate Revocation Approval")
		caKeyID := cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_RSA_2048)
		rootProfile := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name: "Root Profile", Purpose: certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
			ValidityDuration: durationpb.New(365 * 24 * time.Hour),
		})
		caID := cmn.CACreate(t, client, &caPB.CertificateAuthority{
			Name: "Gated CA", KeyId: new(caKeyID.String()),
			Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
			CertificateProfileId: rootProfile.String(), RevocationApprovalProfileId: &caApproval,
			ProviderConfig: cmn.X509AuthorityConfigAny("Gated CA", 30*time.Minute),
		})
		profileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:                        "Gated Certificate Profile",
			Purpose:                     certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration:            durationpb.New(time.Hour),
			RevocationApprovalProfileId: &certApproval,
		})
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name: "Gated Revocation End Entity Profile", AllowedRequests: 1,
			DefaultCertificateProfileId: new(profileID.String()), DefaultCertificateAuthorityId: new(caID.String()),
		})
		eeID := cmn.EECreate(t, client, &eePB.EndEntity{
			LoginId: "revocation-approval", EndEntityProfileId: eeProfileID.String(),
			CertificateProfileId: profileID.String(), CertificateAuthorityId: caID.String(),
		})
		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{})
		result := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
			EndEntityId: new(eeID.String()), Request: pkcs10Artifact(csr),
		})
		cert := result.GetCertificate()
		require.NotNil(t, cert)

		byID := cmn.RevokeEndEntityCertificate(t, client, eeID, cert.GetIdUUID())
		retry := cmn.RevokeEndEntityCertificate(t, client, eeID, cert.GetIdUUID())
		require.Equal(t, byID.WorkItemIds, retry.WorkItemIds)
		item := cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_CERTIFICATE, cert.GetIdUUID())
		require.Equal(t, []string{item.Id}, byID.WorkItemIds)
		require.Equal(t, certApproval, item.ApprovalProfileId)
		require.Nil(t, cmn.GetCertificateByID(t, client, cert.Id).Certificate.RevocationMetadata)

		cmn.RejectWorkItem(t, client, item.GetIdUUID())
		require.Nil(t, cmn.GetCertificateByID(t, client, cert.Id).Certificate.RevocationMetadata)

		bySerial := cmn.RevokeExternalCertificate(t, client, &certificatev1.RevokeCertificateBySerialRequest{
			CertificateSerialNumber: "0" + cert.SerialDisplay, CertificateAuthorityId: caID.String(),
			KeyId: new(caKeyID.String()), RevocationReasonCode: "key_compromise",
		})
		item = cmn.RequireSinglePendingWorkItemByResource(t, client, authPB.Resource_RESOURCE_CERTIFICATE, cert.GetIdUUID())
		require.Equal(t, item.Id, bySerial.GetWorkItemId())
		require.Equal(t, certApproval, item.ApprovalProfileId)
		require.Nil(t, cmn.GetCertificateByID(t, client, cert.Id).Certificate.RevocationMetadata)

		cmn.ApproveWorkItem(t, client, item.GetIdUUID())
		revocation := cmn.GetCertificateByID(t, client, cert.Id).Certificate.RevocationMetadata
		require.NotNil(t, revocation)
		require.Equal(t, "key_compromise", revocation.RevocationReason)
		byID = cmn.RevokeEndEntityCertificate(t, client, eeID, cert.GetIdUUID())
		require.Len(t, byID.WorkItemIds, 1)
		cmn.ApproveWorkItem(t, client, uuid.MustParse(byID.WorkItemIds[0]))
		revocation = cmn.GetCertificateByID(t, client, cert.Id).Certificate.RevocationMetadata
		require.NotNil(t, revocation)
		require.Equal(t, "certificate_hold", revocation.RevocationReason)

		queueReason := func(reason string) uuid.UUID {
			t.Helper()
			pending := cmn.RevokeExternalCertificate(t, client, &certificatev1.RevokeCertificateBySerialRequest{
				CertificateSerialNumber: cert.SerialDisplay, CertificateAuthorityId: caID.String(),
				KeyId: new(caKeyID.String()), RevocationReasonCode: reason,
			})
			return uuid.MustParse(pending.GetWorkItemId())
		}
		older := queueReason("superseded")
		newer := queueReason("cessation_of_operation")
		cmn.ApproveWorkItem(t, client, newer)
		cmn.ApproveWorkItem(t, client, older)
		revocation = cmn.GetCertificateByID(t, client, cert.Id).Certificate.RevocationMetadata
		require.NotNil(t, revocation)
		require.Equal(t, "cessation_of_operation", revocation.RevocationReason)

		externalSerial := big.NewInt(123456789)
		external := cmn.RevokeExternalCertificate(t, client, &certificatev1.RevokeCertificateBySerialRequest{
			CertificateSerialNumber: externalSerial.String(), CertificateAuthorityId: caID.String(),
			KeyId: new(caKeyID.String()), RevocationReasonCode: "key_compromise",
		})
		item = cmn.RequireSinglePendingWorkItemByResourceType(t, client, authPB.Resource_RESOURCE_CERTIFICATE)
		require.Equal(t, item.Id, external.GetWorkItemId())
		require.Equal(t, caApproval, item.ApprovalProfileId)
		containsExternal := func(crl *x509.RevocationList) bool {
			return slices.ContainsFunc(crl.RevokedCertificateEntries, func(entry x509.RevocationListEntry) bool {
				return entry.SerialNumber.Cmp(externalSerial) == 0
			})
		}
		require.False(t, containsExternal(cmn.GenCrlAndParse(t, client, false, caID)))
		cmn.ApproveWorkItem(t, client, item.GetIdUUID())
		require.True(t, containsExternal(cmn.GenCrlAndParse(t, client, false, caID)))
		require.Empty(t, cmn.GetPendingWorkItemList(t, client).Data)
	})
}
