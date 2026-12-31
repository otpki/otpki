package apply

import (
	"fmt"
	"testing"

	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
	"github.com/otpki/otpki/internal/services/issuance/endentity"

	"github.com/google/uuid"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
)

// The end entity profile carries a provider *profile* config message while
// EndEntity.ProviderConfig must carry the provider *entity* config message.
// Applying the profile must not copy the profile's Any onto the entity.
func TestApplyProfilesDoesNotCopyProfileProviderConfig(t *testing.T) {
	t.Parallel()

	profileCfg, err := anypb.New(&x509v1.EndEntityProfileConfig{})
	require.NoError(t, err)

	certProf := &certProfilePB.CertificateProfile{Id: uuid.NewString()}
	eeProf := &eeProfilePB.EndEntityProfile{
		DefaultCertificateProfileId:   new(certProf.Id),
		DefaultCertificateAuthorityId: new(uuid.NewString()),
		ProviderId:                    "x509",
		ProviderConfig:                profileCfg,
	}
	ee := &eePB.EndEntity{}

	applied, err := Profiles(t.Context(), ee, eeProf, certProf)
	require.NoError(t, err)
	assert.Equal(t, "x509", applied.ProviderId)
	assert.Nil(t, applied.ProviderConfig, "profile provider config must not be copied onto the entity")
}

func TestApplyProfilesKeepsEntityProviderConfig(t *testing.T) {
	t.Parallel()

	entityCfg, err := anypb.New(&x509v1.EndEntityConfig{})
	require.NoError(t, err)
	profileCfg, err := anypb.New(&x509v1.EndEntityProfileConfig{})
	require.NoError(t, err)

	certProf := &certProfilePB.CertificateProfile{Id: uuid.NewString()}
	eeProf := &eeProfilePB.EndEntityProfile{
		DefaultCertificateProfileId:   new(certProf.Id),
		DefaultCertificateAuthorityId: new(uuid.NewString()),
		ProviderId:                    "x509",
		ProviderConfig:                profileCfg,
	}
	ee := &eePB.EndEntity{ProviderConfig: entityCfg}

	applied, err := Profiles(t.Context(), ee, eeProf, certProf)
	require.NoError(t, err)
	assert.Same(t, entityCfg, applied.ProviderConfig, "entity-supplied provider config must be preserved")
}

func TestApplyProfilesKeyRecoverable(t *testing.T) {
	t.Parallel()

	certProf := &certProfilePB.CertificateProfile{Id: uuid.NewString()}
	newProfile := func(use, def, required bool) *eeProfilePB.EndEntityProfile {
		return &eeProfilePB.EndEntityProfile{
			DefaultCertificateProfileId:   new(certProf.Id),
			DefaultCertificateAuthorityId: new(uuid.NewString()),
			ProviderId:                    "x509",
			UseKeyRecoverable:             use,
			KeyRecoverable:                def,
			KeyRecoverableRequired:        required,
		}
	}

	// Required wins over everything, including an entity that opted out.
	applied, err := Profiles(t.Context(), &eePB.EndEntity{}, newProfile(true, true, true), certProf)
	require.NoError(t, err)
	assert.True(t, applied.KeyRecoverable)

	applied, err = Profiles(t.Context(), &eePB.EndEntity{KeyRecoverable: false}, newProfile(true, false, true), certProf)
	require.NoError(t, err)
	assert.True(t, applied.KeyRecoverable)

	// Not allowed clears an entity that opted in.
	applied, err = Profiles(t.Context(), &eePB.EndEntity{KeyRecoverable: true}, newProfile(false, true, false), certProf)
	require.NoError(t, err)
	assert.False(t, applied.KeyRecoverable)

	// Allowed: entity opt-in wins over a false profile default.
	applied, err = Profiles(t.Context(), &eePB.EndEntity{KeyRecoverable: true}, newProfile(true, false, false), certProf)
	require.NoError(t, err)
	assert.True(t, applied.KeyRecoverable)

	// Allowed: profile default applies when the entity did not opt in.
	applied, err = Profiles(t.Context(), &eePB.EndEntity{}, newProfile(true, true, false), certProf)
	require.NoError(t, err)
	assert.True(t, applied.KeyRecoverable)

	applied, err = Profiles(t.Context(), &eePB.EndEntity{}, newProfile(true, false, false), certProf)
	require.NoError(t, err)
	assert.False(t, applied.KeyRecoverable)
}

func TestPolicyValidationMarkerPreservesOrdinaryError(t *testing.T) {
	cp := &certProfilePB.CertificateProfile{Id: uuid.NewString()}
	ep := &eeProfilePB.EndEntityProfile{UseEmail: true, EmailRequired: true}
	_, err := Profiles(t.Context(), &eePB.EndEntity{}, ep, cp)
	require.True(t, endentity.IsPolicyValidation(err))
	require.EqualError(t, err, "email is required")
	require.Equal(t, connect.CodeInvalidArgument, oopsie.ConnectCodeOf(err))
	require.Equal(t, "end entity data is invalid", oopsie.FromError(err).Public())
	_, err = Profiles(t.Context(), &eePB.EndEntity{}, nil, cp)
	require.Error(t, err)
	require.False(t, endentity.IsPolicyValidation(err), "missing profile is not a policy decision")
}

func TestPolicyValidationClassificationSurvivesWire(t *testing.T) {
	cp := &certProfilePB.CertificateProfile{Id: uuid.NewString()}
	ep := &eeProfilePB.EndEntityProfile{UseEmail: true, EmailRequired: true}
	_, policy := Profiles(t.Context(), &eePB.EndEntity{}, ep, cp)
	for name, err := range map[string]error{
		"direct":         policy,
		"fmt wrapper":    fmt.Errorf("enrolling: %w", policy),
		"oopsie wrapper": oopsie.Wrapf(t.Context(), policy, "enrolling"),
	} {
		t.Run(name, func(t *testing.T) {
			encoded, err := oopsie.Marshal(err)
			require.NoError(t, err)
			decoded, err := oopsie.Unmarshal(encoded)
			require.NoError(t, err)
			require.True(t, endentity.IsPolicyValidation(decoded))
			require.Equal(t, "profile_policy_rejected", decoded.Envelope().Context["enrollment_error"])
			require.Equal(t, connect.CodeInvalidArgument, oopsie.ConnectCodeOf(decoded))
			require.Equal(t, "end entity data is invalid", decoded.Public())
		})
	}
}
