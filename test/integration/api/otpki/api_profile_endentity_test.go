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
	endEntityPB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/otpki/pgprotopaginate/paginate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/durationpb"
)

// TestProfileCreationAndUsage tests the creation of certificate and end entity profiles,
// as well as using them for end entity and certificate creation
func TestProfileCreationAndUsage(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)

		// Test basic certificate profile creation
		t.Run("CreateCertificateProfile", func(t *testing.T) {
			certProfile := &certProfilePB.CertificateProfile{
				Name:             "Test Certificate Profile",
				Description:      "Test description for certificate profile",
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration: durationpb.New(24 * time.Hour),
			}

			certProfileID := cmn.CertProfileCreate(t, client, certProfile)
			assert.NotZero(t, certProfileID, "Certificate profile ID should not be zero")

			// Verify the profile was created correctly
			getResp := cmn.GetCertificateProfile(t, client, certProfileID)
			assert.Equal(t, certProfile.Name, getResp.Profile.Name)
			assert.Equal(t, certProfile.Description, getResp.Profile.Description)
			assert.Equal(t, certProfile.Purpose, getResp.Profile.Purpose)
			assert.Equal(t, certProfile.ValidityDuration.Seconds, getResp.Profile.ValidityDuration.Seconds)
		})

		// Test basic end entity profile creation
		t.Run("CreateEndEntityProfile", func(t *testing.T) {
			// Create prerequisite certificate profile
			certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:             "Certificate Profile for EE",
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration: durationpb.New(24 * time.Hour),
			})

			eeProfile := &eeProfilePB.EndEntityProfile{
				Name:                             "Test End Entity Profile",
				Description:                      "Test description for end entity profile",
				DefaultCertificateProfileId:      new(certProfileID.String()),
				DefaultCertificateAuthorityId:    new(caID.String()),
				AllowRenewalBeforeExpirationDays: 14,
			}

			eeProfileID := cmn.EEProfileCreate(t, client, eeProfile)
			assert.NotZero(t, eeProfileID, "End entity profile ID should not be zero")

			// Verify the profile was created correctly
			getResp := cmn.GetEndEntityProfile(t, client, eeProfileID)
			assert.Equal(t, eeProfile.Name, getResp.Profile.Name)
			assert.Equal(t, eeProfile.Description, getResp.Profile.Description)
			assert.Equal(t, eeProfile.DefaultCertificateProfileId, getResp.Profile.DefaultCertificateProfileId)
			assert.Equal(t, eeProfile.DefaultCertificateAuthorityId, getResp.Profile.DefaultCertificateAuthorityId)
			assert.EqualValues(t, eeProfile.AllowRenewalBeforeExpirationDays, getResp.Profile.AllowRenewalBeforeExpirationDays)

			cmn.EEProfilePartialUpdate(t, client, eeProfileID, &eeProfilePB.EndEntityProfile{
				AllowRenewalBeforeExpirationDays: 30,
			})

			// the read can land on a peer replica whose store cache learns
			// of the write through pulse invalidation - allow it to converge
			require.Eventually(t, func() bool {
				getResp = cmn.GetEndEntityProfile(t, client, eeProfileID)
				return assert.ObjectsAreEqualValues(30, getResp.Profile.AllowRenewalBeforeExpirationDays)
			}, 10*time.Second, 50*time.Millisecond)
			assert.EqualValues(t, 30, getResp.Profile.AllowRenewalBeforeExpirationDays)
		})

		// Test end entity creation using profiles
		t.Run("CreateEndEntityUsingProfile", func(t *testing.T) {
			// Create certificate profile
			certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:             "Cert Profile for EE Creation",
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration: durationpb.New(24 * time.Hour),
			})

			// Create end entity profile
			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          "EE Profile for Creation",
				DefaultCertificateProfileId:   new(certProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
			})

			// Create end entity using the profile
			endEntityName := "test-end-entity-1"
			eeProfileIDStr := eeProfileID.String()
			ee := &eePB.EndEntity{
				LoginId:              endEntityName,
				EndEntityProfileId:   eeProfileIDStr,
				CertificateProfileId: certProfileID.String(),
			}
			eeID := cmn.EECreate(t, client, ee)
			assert.NotZero(t, eeID, "End entity ID should not be zero")

			// Verify the end entity was created correctly
			eeResp := cmn.GetEE(t, client, eeID)
			assert.Equal(t, endEntityName, eeResp.EndEntity.LoginId)
			require.NotNil(t, eeResp.EndEntity.EndEntityProfileId)
			assert.Equal(t, eeProfileID.String(), eeResp.EndEntity.GetEndEntityProfileId())
		})

		// Test full workflow: create profiles, end entity, and certificate
		t.Run("FullWorkflow", func(t *testing.T) {
			// Create certificate profile
			certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:             "Full Workflow Cert Profile",
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration: durationpb.New(24 * time.Hour),
			})

			// Create end entity profile
			// Create end entity using the profile
			endEntityName := "full-workflow-ee"
			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{
				Subject: pkix.Name{
					CommonName:   "test.dom",
					Organization: []string{"ISS"},
				},
			})
			eepID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          "Full Workflow EE Profile",
				DefaultCertificateProfileId:   new(certProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
			})
			eeProfileIDStr := eepID.String()
			eeID := cmn.EECreate(t, client, &eePB.EndEntity{
				LoginId:                endEntityName,
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   certProfileID.String(),
				CertificateAuthorityId: caID.String(),
			})
			eeIDStr := eeID.String()
			enrollResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			})

			assert.Equal(t, endEntityName, enrollResp.EndEntity.LoginId)
			parsedCert, err := x509.ParseCertificate(enrollResp.Certificate.GetCertificateChain()[0].GetData())
			require.NoError(t, err)
			// Verify the certificate was created with the correct subject
			assert.Equal(t, "test.dom", parsedCert.Subject.CommonName)
			assert.Contains(t, parsedCert.Subject.Organization, "ISS")
		})
	})
}

// TestProfileEndEntityOperations tests more complex operations with profiles and end entities
func TestProfileEndEntityOperations(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)

		// Test certificate profile update operations
		t.Run("CertificateProfileUpdates", func(t *testing.T) {
			// Create initial profile
			initialProfile := &certProfilePB.CertificateProfile{
				Name:             "Initial Cert Profile",
				Description:      "Initial description",
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration: durationpb.New(24 * time.Hour),
			}

			profileID := cmn.CertProfileCreate(t, client, initialProfile)

			// Test full update
			updatedProfile := &certProfilePB.CertificateProfile{
				Name:             "Updated Cert Profile",
				Description:      "Updated description",
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration: durationpb.New(48 * time.Hour),
			}

			cmn.CertProfileUpdate(t, client, profileID, updatedProfile)

			// Verify the update
			getResp := cmn.GetCertificateProfile(t, client, profileID)
			assert.Equal(t, "Updated Cert Profile", getResp.Profile.Name)
			assert.Equal(t, "Updated description", getResp.Profile.Description)
			assert.Equal(t, int64(48*60*60), getResp.Profile.ValidityDuration.Seconds)

			// Test partial update
			partialProfile := &certProfilePB.CertificateProfile{
				Name: "Partially Updated Profile",
			}

			cmn.CertProfilePartialUpdate(t, client, profileID, partialProfile)

			// the read can land on a peer replica whose store cache learns
			// of the write through pulse invalidation - allow it to converge
			require.Eventually(t, func() bool {
				getResp = cmn.GetCertificateProfile(t, client, profileID)
				return assert.ObjectsAreEqual("Partially Updated Profile", getResp.Profile.Name)
			}, 10*time.Second, 50*time.Millisecond)
			// Verify only the name was updated
			assert.Equal(t, "Partially Updated Profile", getResp.Profile.Name)
			assert.Equal(t, "Updated description", getResp.Profile.Description)        // Unchanged
			assert.Equal(t, int64(48*60*60), getResp.Profile.ValidityDuration.Seconds) // Unchanged
		})

		// Test creating multiple end entities with the same profile
		t.Run("MultipleEndEntitiesWithSameProfile", func(t *testing.T) {
			// Create certificate profile
			certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:             "Shared Cert Profile",
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration: durationpb.New(24 * time.Hour),
			})

			// Create end entity profile
			eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          "Shared EE Profile",
				DefaultCertificateProfileId:   new(certProfileID.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
			})

			// Create multiple end entities with the same profile
			numEntities := 3
			var endEntityIDs []uuid.UUID

			for i := range numEntities {
				eeName := fmt.Sprintf("shared-profile-ee-%d", i+1)
				eeProfileIDStr := eeProfileID.String()
				ee := &eePB.EndEntity{
					LoginId:              eeName,
					EndEntityProfileId:   eeProfileIDStr,
					CertificateProfileId: certProfileID.String(),
				}
				eeID := cmn.EECreate(t, client, ee)
				endEntityIDs = append(endEntityIDs, eeID)
			}

			// Verify each end entity was created correctly with the same profile
			for i, eeID := range endEntityIDs {
				eeResp := cmn.GetEE(t, client, eeID)
				expectedName := fmt.Sprintf("shared-profile-ee-%d", i+1)
				require.NotNil(t, eeResp.EndEntity.EndEntityProfileId)
				assert.Equal(t, expectedName, eeResp.EndEntity.LoginId)
				assert.Equal(t, eeProfileID.String(), eeResp.EndEntity.GetEndEntityProfileId())
			}

			// List all end entities and verify the count includes our created ones
			eeListResp := cmn.GetList[*endEntityPB.GetEndEntityListResponse](
				t, client, "end-entities",
				paginate.NewQueryClient().
					Eq("end_entity_profile_id", eeProfileID).
					SortAsc("id"),
			)

			// Verify we have at least the number of entities we created
			assert.GreaterOrEqual(t, len(eeListResp.Data), numEntities)

			// Verify all our created entities are in the list
			foundIDs := make(map[uuid.UUID]bool)
			for _, ee := range eeListResp.Data {
				foundIDs[ee.GetIdUUID()] = true
			}

			for _, eeID := range endEntityIDs {
				assert.Contains(t, foundIDs, eeID, "End entity ID %s should be in the list", eeID)
			}
		})
	})
}
