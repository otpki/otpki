package otpki_test

import (
	"bytes"
	"crypto/x509/pkix"
	"net/http"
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
	endEntityPB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestCoreApiUsage(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)
		waitForTaskGenCrl(t, client, caID)

		// Perform a series of operations that demo the intended use of each route
		// And how the outputs are used in sequence with subsequent requests
		caGetResp := cmn.GetCA(t, client, caID)
		assert.Equal(t, caID, caGetResp.CertificateAuthority.GetIdUUID(), "Fetches a CA by id")

		// Get a cert from a CSR:
		// Generate default profiles:
		endEntityCertProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "TEST CERTIFICATE PROFILE - 1",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "TEST EE PROFILE - 1",
			DefaultCertificateProfileId:   new(endEntityCertProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
			AllowedRequests:               3,
		})
		eeProfileIDStr := eeProfileID.String()
		ee := &eePB.EndEntity{
			LoginId:                "tacocat",
			EndEntityProfileId:     eeProfileIDStr,
			CertificateProfileId:   endEntityCertProfileID.String(),
			CertificateAuthorityId: caID.String(),
		}

		t.Run("CreateAndEnrollInOneRequest", func(t *testing.T) {
			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "one-shot-ee"}})
			response := cmn.CreateEnrollmentWithEndEntity(t, client, &enrollPB.EnrollmentRequest{
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			}, &eePB.EndEntity{
				LoginId:                "one-shot-enrollment",
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   endEntityCertProfileID.String(),
				CertificateAuthorityId: caID.String(),
			})

			assert.NotEqual(t, uuid.Nil, response.EndEntity.GetIdUUID(), "create-and-enroll should create an end entity")
			assert.NotNil(t, response.Certificate, "create-and-enroll should issue a certificate")
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, response.EndEntity.Status)
			assert.EqualValues(t, 2, response.EndEntity.RemainingRequests)
		})

		t.Run("CreateAndEnrollRejectsBothExistingAndNewEndEntityTargets", func(t *testing.T) {
			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "one-shot-invalid-both"}})
			endEntityID := uuid.New().String()
			resp, data := cmn.CreateEnrollmentRaw(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &endEntityID,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			}, &eePB.EndEntity{
				LoginId:                "one-shot-invalid-both",
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   endEntityCertProfileID.String(),
				CertificateAuthorityId: caID.String(),
			})
			api.CheckResponse(t, resp, data, 400)
			assert.Contains(t, string(data), `"code":3`)
			assert.Contains(t, string(data), "enrollment data is invalid")
		})

		t.Run("CreateAndEnrollRejectsMissingEndEntityTarget", func(t *testing.T) {
			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "one-shot-invalid-none"}})
			resp, data := cmn.CreateEnrollmentRaw(t, client, &enrollPB.EnrollmentRequest{
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			}, nil)
			api.CheckResponse(t, resp, data, 400)
			assert.Contains(t, string(data), `"code":3`)
			assert.Contains(t, string(data), "enrollment data is invalid")
		})

		t.Run("ExistingEECanEnrollByLoginIDAndPassword", func(t *testing.T) {
			eeWithPassword := &eePB.EndEntity{
				LoginId:                "tacocat-login-route",
				Password:               "super-secret-password",
				EndEntityProfileId:     eeProfileIDStr,
				CertificateProfileId:   endEntityCertProfileID.String(),
				CertificateAuthorityId: caID.String(),
			}
			eeWithPasswordID := cmn.EECreate(t, client, eeWithPassword)

			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "login-route-ee"}})
			loginRouteResp := cmn.CreateEnrollmentForExistingEndEntityWithLogin(t, client, &enrollPB.EnrollmentRequest{
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			}, eeWithPassword.LoginId, eeWithPassword.Password)

			assert.Equal(t, eeWithPasswordID, loginRouteResp.EndEntity.GetIdUUID(), "login-id enrollment should resolve the correct end entity")
			assert.NotNil(t, loginRouteResp.Certificate, "login-id enrollment should issue a certificate")
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, loginRouteResp.EndEntity.Status)
			assert.EqualValues(t, 2, loginRouteResp.EndEntity.RemainingRequests)
		})

		eeID := cmn.EECreate(t, client, ee)
		initialEE := cmn.GetEE(t, client, eeID)
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, initialEE.EndEntity.Status, "admin-created EE should still default to NEW")
		assert.EqualValues(t, 3, initialEE.EndEntity.RemainingRequests, "profile allowed requests should be applied on create")
		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "test-ee"}})
		eeIDStr := eeID.String()
		eeEnrollResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
			EndEntityId: &eeIDStr,
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		})
		assert.Equal(t, eeID, eeEnrollResp.EndEntity.GetIdUUID(), "fetched the correct ee")
		assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, eeEnrollResp.EndEntity.Status)
		assert.EqualValues(t, 2, eeEnrollResp.EndEntity.RemainingRequests)
		// Get EE
		t.Run("GetEE", func(t *testing.T) {
			eeResp := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eeID, eeResp.EndEntity.GetIdUUID(), "fetched the created ee")
		})

		t.Run("CertificateOperations", func(t *testing.T) {
			secondResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			})
			assert.Equal(t, eeID, secondResp.EndEntity.GetIdUUID(), "fetched the correct ee")
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, secondResp.EndEntity.Status)
			assert.EqualValues(t, 1, secondResp.EndEntity.RemainingRequests)

			thirdResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			})
			assert.Equal(t, eeID, thirdResp.EndEntity.GetIdUUID(), "fetched the correct ee")
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, thirdResp.EndEntity.Status)
			assert.EqualValues(t, 0, thirdResp.EndEntity.RemainingRequests)

			resp, data := cmn.CreateEnrollmentForExistingEndEntityRaw(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			}, "", "")
			assert.NotEqual(t, 200, resp.StatusCode, "enrollment should be rejected once no requests remain")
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
					assert.ObjectsAreEqualValues(3, resetEE.EndEntity.RemainingRequests)
			}, 10*time.Second, 50*time.Millisecond)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, resetEE.EndEntity.Status)
			assert.EqualValues(t, 3, resetEE.EndEntity.RemainingRequests, "resetting status to NEW should reapply profile request allowance")

			renewedResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
				EndEntityId: &eeIDStr,
				Request: &caPB.CertificateAuthorityArtifact{
					Format: "pkcs10-der",
					Data:   csr,
				},
			})
			assert.Equal(t, eeID, renewedResp.EndEntity.GetIdUUID(), "fetched the correct ee")
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, renewedResp.EndEntity.Status)
			assert.EqualValues(t, 2, renewedResp.EndEntity.RemainingRequests)

			latestEE := cmn.GetEE(t, client, eeID)
			assert.Equal(t, eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, latestEE.EndEntity.Status)
			assert.EqualValues(t, 2, latestEE.EndEntity.RemainingRequests)

			// Revoke
			cmn.RevokeEndEntityCertificate(t, client, renewedResp.EndEntity.GetIdUUID(), renewedResp.Certificate.GetIdUUID())
			// Generate CRL
			crlData := cmn.GenCrlAndParse(t, client, false, caID)
			if _, err := x509.ParseRevocationList(crlData.Raw); err != nil {
				t.Fatal(err)
			}
		})

		// test delete endpoints
		// Profile
		t.Run("ProfileDelete", func(t *testing.T) {
			testDeleteProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:             "TEST CERTIFICATE PROFILE - 2",
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration: durationpb.New(1 * time.Hour),
			})
			cmn.CertProfileDelete(t, client, testDeleteProfileID)
		})

		// EE
		t.Run("EEDelete", func(t *testing.T) {
			ee2 := &eePB.EndEntity{
				EndEntityProfileId:     eeProfileIDStr,
				LoginId:                "2tacocat2",
				CertificateProfileId:   endEntityCertProfileID.String(),
				CertificateAuthorityId: caID.String(),
			}
			testDeleteEEId := cmn.EECreate(t, client, ee2)
			cmn.EEDelete(t, client, testDeleteEEId)
		})

		// Key
		t.Run("KeyDelete", func(t *testing.T) {
			testDeleteKeyID := cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_RSA_2048)
			cmn.KeyDelete(t, client, testDeleteKeyID)
		})
	})
}

func TestBadIdProfileUpdates(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)

		certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "test-certprof",
			ValidityDuration: durationpb.New(1 * time.Hour),
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
		})
		if certProfileID == uuid.Nil {
			t.Fatal("profile incorrectly using id passed in request")
		}
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "test-eeprof",
			DefaultCertificateAuthorityId: new(caID.String()),
			DefaultCertificateProfileId:   new(certProfileID.String()),
		})
		if eeProfileID == uuid.Nil {
			t.Fatal("profile incorrectly using id passed in request")
		}
		cmn.CertProfileUpdate(t, client, certProfileID, &certProfilePB.CertificateProfile{
			Name:             "test-certprof",
			ValidityDuration: durationpb.New(1 * time.Hour),
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
		})
		cmn.EEProfileUpdate(t, client, eeProfileID, &eeProfilePB.EndEntityProfile{
			Name:                          "test-eeprof",
			DefaultCertificateAuthorityId: new(caID.String()),
			DefaultCertificateProfileId:   new(certProfileID.String()),
		})
		certProf := cmn.GetCertificateProfile(t, client, certProfileID)
		if certProf.Profile.GetIdUUID() != certProfileID {
			t.Fatalf("ID on profile does not match ID of lookup! %s, %s", certProf.Profile.GetIdUUID(), certProfileID)
		}
		eeProf := cmn.GetEndEntityProfile(t, client, eeProfileID)
		if eeProf.Profile.GetIdUUID() != eeProfileID {
			t.Fatalf("ID on profile does not match ID of lookup! %s, %s", eeProf.Profile.GetIdUUID(), eeProfileID)
		}
	})
}

func TestCertProfilePartialUpdate(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()

		// Create a certificate profile to test with
		initialProfile := &certProfilePB.CertificateProfile{
			Name:             "Test Certificate Profile",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
			Description:      "Initial description",
		}
		profileID := cmn.CertProfileCreate(t, client, initialProfile)

		// Test 1: Update only the name with update_mask
		t.Run("UpdateSingleField", func(t *testing.T) {
			// Get current profile state
			getResp := cmn.GetCertificateProfile(t, client, profileID)
			origProfile := getResp.Profile
			require.NotNil(t, origProfile)

			// Update only the name
			updatedProfile := &certProfilePB.CertificateProfile{
				Name: "Updated Name",
			}

			// Perform partial update
			cmn.CertProfilePartialUpdate(t, client, profileID, updatedProfile)

			// the read can land on a peer replica whose store cache learns
			// of the write through pulse invalidation - allow it to converge
			require.Eventually(t, func() bool {
				getResp = cmn.GetCertificateProfile(t, client, profileID)
				return assert.ObjectsAreEqual("Updated Name", getResp.Profile.Name)
			}, 10*time.Second, 50*time.Millisecond)
			// Get updated profile to verify changes
			updatedProf := getResp.Profile

			// Verify that only name was changed, other fields remain the same
			assert.Equal(t, "Updated Name", updatedProf.Name)
			assert.Equal(t, origProfile.Description, updatedProf.Description)
			assert.Equal(t, origProfile.Purpose, updatedProf.Purpose)
			assert.Equal(t, origProfile.ValidityDuration.Seconds, updatedProf.ValidityDuration.Seconds)
		})

		// Test 2: Update multiple fields with update_mask
		t.Run("UpdateMultipleFields", func(t *testing.T) {
			// Get current profile state
			getResp := cmn.GetCertificateProfile(t, client, profileID)
			origProfile := getResp.Profile
			require.NotNil(t, origProfile)

			// Update name and description
			updatedProfile := &certProfilePB.CertificateProfile{
				Name:        "Multi-Updated Name",
				Description: "Updated description",
			}

			// Perform partial update
			cmn.CertProfilePartialUpdate(t, client, profileID, updatedProfile)

			// the read can land on a peer replica whose store cache learns
			// of the write through pulse invalidation - allow it to converge
			require.Eventually(t, func() bool {
				getResp = cmn.GetCertificateProfile(t, client, profileID)
				return assert.ObjectsAreEqual("Multi-Updated Name", getResp.Profile.Name)
			}, 10*time.Second, 50*time.Millisecond)
			// Get updated profile to verify changes
			updatedProf := getResp.Profile

			// Verify that only specified fields were changed
			assert.Equal(t, "Multi-Updated Name", updatedProf.Name)
			assert.Equal(t, "Updated description", updatedProf.Description)
			assert.Equal(t, origProfile.Purpose, updatedProf.Purpose)
			assert.Equal(t, origProfile.ValidityDuration.Seconds, updatedProf.ValidityDuration.Seconds)
		})
	})
}

// TestEndEntityProfilePartialUpdate tests partial updates for End Entity profiles
func TestEndEntityProfilePartialUpdate(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)

		// Create prerequisite certificate profile
		certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "Test Certificate Profile for EE",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})

		// Create initial end entity profile
		initialEEProfile := &eeProfilePB.EndEntityProfile{
			Name:                             "Test End Entity Profile",
			Description:                      "Initial EE description",
			PasswordRequired:                 true,
			AllowRenewalBeforeExpirationDays: 14,
			PasswordExpiration:               durationpb.New(time.Hour),
			DefaultCertificateProfileId:      new(certProfileID.String()),
			DefaultCertificateAuthorityId:    new(caID.String()),
		}
		eeProfileID := cmn.EEProfileCreate(t, client, initialEEProfile)

		// Test 1: Update only the name with update_mask
		t.Run("UpdateSingleField", func(t *testing.T) {
			// Get current profile state
			getResp := cmn.GetEndEntityProfile(t, client, eeProfileID)
			origProfile := getResp.Profile
			require.NotNil(t, origProfile)

			// Update only the name
			updatedProfile := &eeProfilePB.EndEntityProfile{
				Id:   eeProfileID.String(),
				Name: "Updated EE Name",
			}

			// Perform partial update
			cmn.EEProfilePartialUpdate(t, client, eeProfileID, updatedProfile)

			// the read can land on a peer replica whose store cache learns
			// of the write through pulse invalidation - allow it to converge
			require.Eventually(t, func() bool {
				getResp = cmn.GetEndEntityProfile(t, client, eeProfileID)
				return assert.ObjectsAreEqual("Updated EE Name", getResp.Profile.Name)
			}, 10*time.Second, 50*time.Millisecond)
			// Get updated profile to verify changes
			updatedProf := getResp.Profile

			// Verify that only name was changed, other fields remain the same
			assert.Equal(t, "Updated EE Name", updatedProf.Name)
			assert.Equal(t, origProfile.Description, updatedProf.Description)
			assert.Equal(t, origProfile.DefaultCertificateProfileId, updatedProf.DefaultCertificateProfileId)
			assert.Equal(t, origProfile.DefaultCertificateAuthorityId, updatedProf.DefaultCertificateAuthorityId)
		})
		t.Run("ClearDefaultValues", func(t *testing.T) {
			before := cmn.GetEndEntityProfile(t, client, eeProfileID).GetProfile()
			// Use raw JSON so explicitly supplied defaults are retained on the wire
			body := bytes.NewBufferString(`{"description":"","passwordRequired":false,"allowRenewalBeforeExpirationDays":0,"passwordExpiration":null}`)
			resp, data := client.Patch(t, "/v1/issuance/profiles/end-entity/"+eeProfileID.String(), body)
			api.CheckResponse(t, resp, data, http.StatusOK)
			require.Eventually(t, func() bool {
				profile := cmn.GetEndEntityProfile(t, client, eeProfileID).GetProfile()
				return profile.GetDescription() == "" && !profile.GetPasswordRequired() &&
					profile.GetAllowRenewalBeforeExpirationDays() == 0 && profile.GetPasswordExpiration().AsDuration() == 0
			}, 10*time.Second, 50*time.Millisecond)
			after := cmn.GetEndEntityProfile(t, client, eeProfileID).GetProfile()
			assert.Equal(t, before.GetName(), after.GetName())
			assert.Equal(t, before.GetDefaultCertificateAuthorityId(), after.GetDefaultCertificateAuthorityId())
			assert.Equal(t, before.GetDefaultCertificateProfileId(), after.GetDefaultCertificateProfileId())
		})
	})
}

// Test for certs issued w/ cert profile with forbidden expiration days adjusts expiration as expected
func TestCertProfileForbiddenExpirationDays(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)

		// Set validity period for days until next sunday, so that cert expires sunday
		now := time.Now().UTC()
		validityDays := (int(time.Sunday) - int(now.Weekday()) + 7) % 7
		if validityDays < 3 {
			validityDays += 7
		}

		expectedExpiration := now.AddDate(0, 0, validityDays)
		t.Logf("Today is %s, validity=%d days would expire on %s (%s)",
			now.Weekday(), validityDays, expectedExpiration.Weekday(), expectedExpiration.Format("2006-01-02"))

		// Test: Expire earlier (default) - forbid Sat/Sun, should expire Friday
		t.Run("ExpireEarlier", func(t *testing.T) {
			// EE cert profile with test validity and forbidden days
			eeCertProfile := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:             "Forbidden Days Test EE Profile - Earlier",
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration: durationpb.New(time.Duration(validityDays) * 24 * time.Hour),
				ForbiddenExpirationDays: []certProfilePB.DayOfWeek{
					certProfilePB.DayOfWeek_DAY_OF_WEEK_SATURDAY,
					certProfilePB.DayOfWeek_DAY_OF_WEEK_SUNDAY,
				},
				ExpirationAdjustmentDirection: certProfilePB.ExpirationAdjustmentDirection_EXPIRATION_ADJUSTMENT_DIRECTION_EARLIER,
			})

			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{})
			eepID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          "Forbidden Days Test EE Profile - Earlier",
				DefaultCertificateProfileId:   new(eeCertProfile.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
			})
			eepIDStr := eepID.String()
			eeID := cmn.EECreate(t, client, &eePB.EndEntity{
				LoginId:                "forbidden-days-test-ee-earlier",
				EndEntityProfileId:     eepIDStr,
				CertificateProfileId:   eeCertProfile.String(),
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
			issuedCert, err := x509.ParseCertificate(enrollResp.Certificate.GetCertificateChain()[0].GetData())
			require.NoError(t, err)

			// Verify that it expires friday
			expirationDay := issuedCert.NotAfter.Weekday()
			assert.Equal(t, time.Friday, expirationDay,
				"Certificate should expire on Friday (adjusted earlier from Sunday), but expires on %s (%s)",
				expirationDay, issuedCert.NotAfter.Format(time.RFC3339))

			t.Logf("Certificate issued with NotAfter: %s (%s) - adjusted earlier from Sunday to Friday",
				issuedCert.NotAfter.Format(time.RFC3339), expirationDay)
		})

		// Test: Expire later - forbid Sat/Sun, should expire Monday
		t.Run("ExpireLater", func(t *testing.T) {
			// EE cert profile with test validity and forbidden days - expire LATER
			eeCertProfile := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:             "Forbidden Days Test EE Profile - Later",
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				ValidityDuration: durationpb.New(time.Duration(validityDays) * 24 * time.Hour),
				ForbiddenExpirationDays: []certProfilePB.DayOfWeek{
					certProfilePB.DayOfWeek_DAY_OF_WEEK_SATURDAY,
					certProfilePB.DayOfWeek_DAY_OF_WEEK_SUNDAY,
				},
				ExpirationAdjustmentDirection: certProfilePB.ExpirationAdjustmentDirection_EXPIRATION_ADJUSTMENT_DIRECTION_LATER,
			})

			csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{})
			eepID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
				Name:                          "Forbidden Days Test EE Profile - Later",
				DefaultCertificateProfileId:   new(eeCertProfile.String()),
				DefaultCertificateAuthorityId: new(caID.String()),
			})
			eepIDStr := eepID.String()
			eeID := cmn.EECreate(t, client, &eePB.EndEntity{
				LoginId:                "forbidden-days-test-ee-later",
				EndEntityProfileId:     eepIDStr,
				CertificateProfileId:   eeCertProfile.String(),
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
			issuedCert, err := x509.ParseCertificate(enrollResp.Certificate.GetCertificateChain()[0].GetData())
			require.NoError(t, err)

			// Confirm monday expiry, adjusted from sunday
			expirationDay := issuedCert.NotAfter.Weekday()
			assert.Equal(t, time.Monday, expirationDay,
				"Certificate should expire on Monday (adjusted later from Sunday), but expires on %s (%s)",
				expirationDay, issuedCert.NotAfter.Format(time.RFC3339))

			t.Logf("Certificate issued with NotAfter: %s (%s) - adjusted later from Sunday to Monday",
				issuedCert.NotAfter.Format(time.RFC3339), expirationDay)
		})
	})
}
