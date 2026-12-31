package otpki_test

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/hibiken/asynq"
	"github.com/otpki/otpki-pkg/log"
	taskPB "github.com/otpki/otpki/gen/otpki/common/core/task/v1"
	issuanceTasks "github.com/otpki/otpki/internal/services/issuance/tasks"
	"github.com/otpki/otpki/internal/services/issuance/tasks/pwexpire"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/google/uuid"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/issuance/endentity"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/samber/do/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/durationpb"
)

type pwExpireSetup struct {
	client  *api.Client
	db      database.Querier
	eeStore endentity.Store
	expire  func(context.Context, *asynq.Task) error
}

// setupWithEEStore resolves the end entity store from an issuance app so the
// expiration scan exercises the local store path, the same one the recurring
// task handler uses.
func setupWithEEStore(t *testing.T, permutation api.TestPermutation) *pwExpireSetup {
	t.Helper()

	dbPool := api.GetPreparedTestingDB(t)
	namespace := api.CreateTestingNamespace(t, dbPool, permutation)
	proxyTargets, injectors := api.StartAppInstances(t, permutation, dbPool, namespace)
	proxy := api.StartTLSProxy(t, proxyTargets...)

	setup := &pwExpireSetup{
		client: api.NewClient(t, proxy.Client(), proxy.URL, injectors),
	}
	for _, injector := range injectors {
		conf := do.MustInvoke[config.Config](injector)
		if !conf.App.IssuanceService {
			continue
		}
		if setup.db == nil {
			setup.db = do.MustInvoke[database.Querier](injector)
		}
		if setup.eeStore == nil {
			setup.eeStore = do.MustInvoke[endentity.Store](injector)
			handler, err := pwexpire.UserPasswordExpireHandler(do.MustInvoke[log.Logger](injector), injector)
			require.NoError(t, err)
			setup.expire = issuanceTasks.WithServicePrincipal(issuanceTasks.PasswordExpireServicePrincipal, handler)
		}
	}
	require.NotNil(t, setup.db)
	require.NotNil(t, setup.eeStore)
	return setup
}

func TestUserPasswordExpiration(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, setupWithEEStore, func(t *testing.T, setup *pwExpireSetup) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, setup.client)
		ctx := superAdminContext(t.Context())

		certProfileID := cmn.CertProfileCreate(t, setup.client, &certProfilePB.CertificateProfile{
			Name:             "PW EXPIRE TEST CERTIFICATE PROFILE",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})
		certProfileIDStr := certProfileID.String()
		caIDStr := caID.String()

		newEEProfile := func(name string, expiration *durationpb.Duration) uuid.UUID {
			return cmn.EEProfileCreate(t, setup.client, &eeProfilePB.EndEntityProfile{
				Name:                          name,
				DefaultCertificateProfileId:   &certProfileIDStr,
				DefaultCertificateAuthorityId: &caIDStr,
				PasswordExpiration:            expiration,
			})
		}
		newEE := func(loginID, profileID string) uuid.UUID {
			return cmn.EECreate(t, setup.client, &eePB.EndEntity{
				LoginId:                loginID,
				Password:               "sup3r-secret",
				EndEntityProfileId:     profileID,
				CertificateProfileId:   certProfileIDStr,
				CertificateAuthorityId: caIDStr,
			})
		}

		// Postgres intervals have microsecond resolution, so use the smallest
		// duration that survives the round trip and is already in the past.
		expiredProfileID := newEEProfile("PW EXPIRE PROFILE", durationpb.New(time.Millisecond)).String()
		disabledProfileID := newEEProfile("PW EXPIRE DISABLED PROFILE", nil).String()
		longProfileID := newEEProfile("PW EXPIRE LONG PROFILE", durationpb.New(time.Hour)).String()

		expiredEE := newEE("pw-expire-ee", expiredProfileID)
		disabledEE := newEE("pw-expire-disabled-ee", disabledProfileID)
		longWindowEE := newEE("pw-expire-long-ee", longProfileID)

		// A non-NEW end entity under the expiring profile must be left alone.
		generatedEE := newEE("pw-expire-generated-ee", expiredProfileID)
		cmn.EEPartialUpdate(t, setup.client, generatedEE, &eePB.EndEntity{
			Status: eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED,
		})

		expired, err := setup.eeStore.ExpireEndEntityPasswords(ctx)
		require.NoError(t, err)
		assert.Contains(t, expired, expiredEE, "expired profile window should expire the NEW end entity")
		assert.NotContains(t, expired, disabledEE, "profile without password_expiration must not expire")
		assert.NotContains(t, expired, longWindowEE, "end entity inside its window must not expire")
		assert.NotContains(t, expired, generatedEE, "GENERATED end entity must not be reprocessed")

		expiredRow, err := setup.db.SelectEndEntity(ctx, expiredEE)
		require.NoError(t, err)
		assert.EqualValues(t, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED, expiredRow.EndEntity.Status)
		assert.Empty(t, expiredRow.EndEntity.Password, "expired end entity password must be cleared")
		assert.Empty(t, expiredRow.EndEntity.PasswordClear, "expired end entity cleartext password must be cleared")

		for _, id := range []uuid.UUID{disabledEE, longWindowEE, generatedEE} {
			row, err := setup.db.SelectEndEntity(ctx, id)
			require.NoError(t, err)
			assert.NotEmpty(t, row.EndEntity.Password, "unexpired end entity password must be kept")
		}

		// The expired end entity can no longer enroll: the stored password was
		// cleared and the GENERATED status blocks enrollment.
		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "pw-expire-ee"}})
		expiredIDStr := expiredEE.String()
		resp, data := cmn.CreateEnrollmentForExistingEndEntityRaw(t, setup.client, &enrollPB.EnrollmentRequest{
			EndEntityId: &expiredIDStr,
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		}, "", "")
		assert.Equal(t, 400, resp.StatusCode)
		assert.Contains(t, string(data), `"code":9`)
		assert.Contains(t, string(data), "end entity is not in a valid state for enrollment")

		// A second run is a no-op for already-expired end entities.
		expired, err = setup.eeStore.ExpireEndEntityPasswords(ctx)
		require.NoError(t, err)
		assert.NotContains(t, expired, expiredEE)

		// Editing the end entity back to NEW restarts the window from the edit
		// time, so a long-window profile still does not expire it.
		cmn.EEPartialUpdate(t, setup.client, longWindowEE, &eePB.EndEntity{
			DisplayName: "edited",
		})
		expired, err = setup.eeStore.ExpireEndEntityPasswords(ctx)
		require.NoError(t, err)
		assert.NotContains(t, expired, longWindowEE)
		// also check the profile lookup using the worker's actual permissions
		require.NoError(t, setup.expire(t.Context(), asynq.NewTask(taskPB.TaskType_TASK_TYPE_USER_PASSWORD_EXPIRE.String(), []byte(`{}`))))
	})
}

// TestEndEntityProfilePasswordExpirationValidation verifies the profile API
// accepts and returns the password expiration window and rejects negatives.
func TestEndEntityProfilePasswordExpirationValidation(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)

		certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "PW EXPIRE VALIDATION CERT PROFILE",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})
		certProfileIDStr := certProfileID.String()
		caIDStr := caID.String()

		profileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "PW EXPIRE ROUNDTRIP PROFILE",
			DefaultCertificateProfileId:   &certProfileIDStr,
			DefaultCertificateAuthorityId: &caIDStr,
			PasswordExpiration:            durationpb.New(90 * time.Minute),
		})
		got := cmn.GetEndEntityProfile(t, client, profileID)
		require.NotNil(t, got.Profile.PasswordExpiration)
		assert.EqualValues(t, (90 * time.Minute).Seconds(), got.Profile.PasswordExpiration.Seconds)

		// A negative expiration must be rejected.
		badProfile := &eeProfilePB.EndEntityProfile{
			Name:                          "PW EXPIRE NEGATIVE PROFILE",
			DefaultCertificateProfileId:   &certProfileIDStr,
			DefaultCertificateAuthorityId: &caIDStr,
			PasswordExpiration:            durationpb.New(-time.Second),
		}
		cmn.EnsureX509EndEntityProfileDefaults(badProfile)
		jsonReq, err := protojson.Marshal(badProfile)
		require.NoError(t, err)
		resp, data := client.Post(t, "/v1/issuance/profiles/end-entity", bytes.NewBuffer(jsonReq))
		assert.Equal(t, 400, resp.StatusCode)
		assert.Contains(t, string(data), `"code":3`)
	})
}
