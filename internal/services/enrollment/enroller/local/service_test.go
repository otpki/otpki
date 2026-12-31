package local

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/uuid"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certificateProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	"github.com/otpki/otpki/internal/services/enrollment/enroller"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	x509Provider "github.com/otpki/otpki/plugins/certificateauthority/x509"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func overlayEnrollRequest(maskPaths ...string) *enroller.EnrollRequest {
	endEntityID := "11111111-1111-1111-1111-111111111111"
	return &enroller.EnrollRequest{
		Enrollment: &enrollPB.EnrollmentRequest{
			EndEntityId: &endEntityID,
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   []byte("csr"),
			},
		},
		EndEntity:           &eePB.EndEntity{Id: endEntityID},
		EndEntityUpdateMask: &fieldmaskpb.FieldMask{Paths: maskPaths},
	}
}

// The enrollment update overlay is authenticated by the end entity's password,
// so it must never carry administrator-managed fields like lifecycle status,
// enrollment quota, login identity, or read-only data. The end entity's own
// configuration stays updatable.
func TestValidateRequestOverlayUpdateMask(t *testing.T) {
	ctx := t.Context()

	for _, path := range []string{
		"status",
		"remaining_requests",
		"login_id",
		"password_clear",
		"provider_id",
		"created_at",
		"updated_at",
		"id",
	} {
		err := validateRequest(ctx, overlayEnrollRequest(path))
		assert.ErrorContains(t, err, "cannot be updated during enrollment", "path %q must be rejected", path)
		assert.ErrorContains(t, err, path, "rejection should name the offending path %q", path)
	}

	err := validateRequest(ctx, overlayEnrollRequest("status", "email"))
	assert.ErrorContains(t, err, "cannot be updated during enrollment")
	assert.ErrorContains(t, err, "status")

	err = validateRequest(ctx, overlayEnrollRequest(
		"display_name",
		"email",
		"description",
		"password",
		"end_entity_profile_id",
		"certificate_profile_id",
		"certificate_authority_id",
		"publisher_ids",
		"validity_start_time_offset",
		"validity_start_date",
		"validity_end_time_offset",
		"validity_end_date",
		"provider_config",
	))
	assert.NoError(t, err)
}

type fakeEEProfileStore struct {
	endentityprofile.Store
	profile *eeProfilePB.EndEntityProfile
	byID    map[uuid.UUID]*eeProfilePB.EndEntityProfile
}

func (f *fakeEEProfileStore) GetEndEntityProfile(_ context.Context, id uuid.UUID) (*eeProfilePB.EndEntityProfile, error) {
	if f.byID != nil {
		profile, ok := f.byID[id]
		if !ok {
			return nil, fmt.Errorf("end entity profile %s not found", id)
		}
		return profile, nil
	}
	if f.profile == nil {
		return nil, fmt.Errorf("end entity profile %s not found", id)
	}
	return f.profile, nil
}

type fakeCertProfileStore struct {
	certificateprofile.Store
	profile *certificateProfilePB.CertificateProfile
}

func (f *fakeCertProfileStore) GetCertificateProfile(context.Context, uuid.UUID) (*certificateProfilePB.CertificateProfile, error) {
	return f.profile, nil
}

type fakeCAStore struct {
	certificateauthority.Store
	cas map[uuid.UUID]*caPB.CertificateAuthority
}

func (f *fakeCAStore) GetCertificateAuthority(_ context.Context, id uuid.UUID) (*caPB.CertificateAuthority, error) {
	ca, ok := f.cas[id]
	if !ok {
		return nil, fmt.Errorf("certificate authority %s not found", id)
	}
	return ca, nil
}

// Fields an enrollee may update through the overlay remain bounded by the end
// entity profile: allowed certificate profiles/CAs/publishers, email rules,
// and validity modifiability are enforced the same as on create.
func TestValidateOverlayConstraints(t *testing.T) {
	ctx := t.Context()
	allowedCertProfile := uuid.Must(uuid.NewV7())
	otherCertProfile := uuid.Must(uuid.NewV7())
	allowedCA := uuid.Must(uuid.NewV7())
	otherCA := uuid.Must(uuid.NewV7())
	allowedPublisher := uuid.Must(uuid.NewV7())
	otherPublisher := uuid.Must(uuid.NewV7())

	profile := &eeProfilePB.EndEntityProfile{
		UseEmail:                         true,
		EmailDomainModifiable:            false,
		EmailDomain:                      "example.com",
		AvailableCertificateProfileIds:   []string{allowedCertProfile.String()},
		AvailableCertificateAuthorityIds: []string{allowedCA.String()},
		AvailablePublisherIds:            []string{allowedPublisher.String()},
		UseValidityStartTime:             true,
		ValidityStartTimeModifiable:      false,
		UseValidityEndTime:               true,
		ValidityEndTimeModifiable:        true,
	}
	x509, err := x509Provider.NewProvider()
	assert.NoError(t, err)
	svc := &Service{
		eep:       &fakeEEProfileStore{profile: profile},
		cp:        &fakeCertProfileStore{profile: &certificateProfilePB.CertificateProfile{AllowValidityOverride: true}},
		providers: map[sdk.ID]sdk.Provider{x509Provider.ID: x509},
		cas: &fakeCAStore{cas: map[uuid.UUID]*caPB.CertificateAuthority{
			allowedCA: {ProviderId: "x509"},
			otherCA:   {ProviderId: "x509"},
		}},
	}
	current := &eePB.EndEntity{
		CertificateProfileId:   allowedCertProfile.String(),
		CertificateAuthorityId: allowedCA.String(),
		ProviderId:             "x509",
	}

	mask := func(paths ...string) *fieldmaskpb.FieldMask {
		return &fieldmaskpb.FieldMask{Paths: paths}
	}

	// certificate profile / CA / publisher must be within the profile's lists
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{CertificateProfileId: allowedCertProfile.String()}, mask("certificate_profile_id"))
	assert.NoError(t, err)
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{CertificateProfileId: otherCertProfile.String()}, mask("certificate_profile_id"))
	assert.ErrorContains(t, err, "certificate profile is not allowed")
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{CertificateAuthorityId: allowedCA.String()}, mask("certificate_authority_id"))
	assert.NoError(t, err)
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{CertificateAuthorityId: otherCA.String()}, mask("certificate_authority_id"))
	assert.ErrorContains(t, err, "certificate authority is not allowed")
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{PublisherIds: []string{allowedPublisher.String()}}, mask("publisher_ids"))
	assert.NoError(t, err)
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{PublisherIds: []string{otherPublisher.String()}}, mask("publisher_ids"))
	assert.ErrorContains(t, err, "publisher is not allowed")

	// email obeys the profile's domain rule
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{Email: "a@example.com"}, mask("email"))
	assert.NoError(t, err)
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{Email: "a@other.com"}, mask("email"))
	assert.ErrorContains(t, err, "email domain")

	// validity requires the profile's modifiable flag
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{}, mask("validity_end_date"))
	assert.NoError(t, err)
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{}, mask("validity_start_date"))
	assert.ErrorContains(t, err, "validity start time is not modifiable")

	// non-governed fields skip profile checks entirely; provider_config still
	// reaches the provider's own validation
	validConfig, err := anypb.New(&x509v1.EndEntityConfig{})
	assert.NoError(t, err)
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{ProviderConfig: validConfig}, mask("provider_config", "display_name", "password"))
	assert.NoError(t, err)
}

// The certificate profile's own override switch gates validity even when the
// end entity profile marks the field modifiable.
func TestValidateOverlayConstraintsValidityCertProfileGate(t *testing.T) {
	ctx := t.Context()
	svc := &Service{
		eep: &fakeEEProfileStore{profile: &eeProfilePB.EndEntityProfile{
			UseValidityEndTime:        true,
			ValidityEndTimeModifiable: true,
		}},
		cp: &fakeCertProfileStore{profile: &certificateProfilePB.CertificateProfile{AllowValidityOverride: false}},
	}
	current := &eePB.EndEntity{CertificateProfileId: uuid.Must(uuid.NewV7()).String()}
	err := svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{}, &fieldmaskpb.FieldMask{Paths: []string{"validity_end_date"}})
	assert.ErrorContains(t, err, "validity override is not allowed")
}

// Switching the end entity profile is allowed: profile-governed fields in the
// same overlay are checked against the new profile, and the new profile must
// exist and serve the entity's provider family.
func TestValidateOverlayConstraintsProfileSwitch(t *testing.T) {
	ctx := t.Context()
	oldProfileID := uuid.Must(uuid.NewV7())
	newProfileID := uuid.Must(uuid.NewV7())
	otherProviderProfileID := uuid.Must(uuid.NewV7())
	oldCertProfile := uuid.Must(uuid.NewV7())
	newCertProfile := uuid.Must(uuid.NewV7())

	svc := &Service{
		eep: &fakeEEProfileStore{byID: map[uuid.UUID]*eeProfilePB.EndEntityProfile{
			oldProfileID: {
				AvailableCertificateProfileIds: []string{oldCertProfile.String()},
				ProviderId:                     "x509",
			},
			newProfileID: {
				AvailableCertificateProfileIds: []string{newCertProfile.String()},
				ProviderId:                     "x509",
			},
			otherProviderProfileID: {ProviderId: "cvc"},
		}},
	}
	current := &eePB.EndEntity{
		EndEntityProfileId:   oldProfileID.String(),
		ProviderId:           "x509",
		CertificateProfileId: oldCertProfile.String(),
	}

	mask := func(paths ...string) *fieldmaskpb.FieldMask {
		return &fieldmaskpb.FieldMask{Paths: paths}
	}

	// the new profile's available lists govern the rest of the overlay
	err := svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{
		EndEntityProfileId:   newProfileID.String(),
		CertificateProfileId: newCertProfile.String(),
	}, mask("end_entity_profile_id", "certificate_profile_id"))
	assert.NoError(t, err)
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{
		EndEntityProfileId:   newProfileID.String(),
		CertificateProfileId: oldCertProfile.String(),
	}, mask("end_entity_profile_id", "certificate_profile_id"))
	assert.ErrorContains(t, err, "certificate profile is not allowed")

	// an unknown profile is rejected
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{
		EndEntityProfileId: uuid.Must(uuid.NewV7()).String(),
	}, mask("end_entity_profile_id"))
	assert.ErrorContains(t, err, "not found")

	// a profile for another provider family can't interpret the entity's
	// provider_config (provider_id itself can't be updated here)
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{
		EndEntityProfileId: otherProviderProfileID.String(),
	}, mask("end_entity_profile_id"))
	assert.ErrorContains(t, err, "profile provider does not match")
}

// provider_config is opaque to the end entity profile: its validation is
// delegated to the provider selected by the effective certificate authority,
// and runs even when no profile-governed field is in the mask.
func TestValidateOverlayConstraintsProviderConfig(t *testing.T) {
	ctx := t.Context()
	x509, err := x509Provider.NewProvider()
	assert.NoError(t, err)

	caID := uuid.Must(uuid.NewV7())
	otherProviderCAID := uuid.Must(uuid.NewV7())
	cas := &fakeCAStore{cas: map[uuid.UUID]*caPB.CertificateAuthority{
		caID:              {ProviderId: "x509"},
		otherProviderCAID: {ProviderId: "cvc"},
	}}
	providers := map[sdk.ID]sdk.Provider{x509Provider.ID: x509}
	// a bare provider_config mask must validate without any profile lookup —
	// this store fails if one happens
	svc := &Service{providers: providers, cas: cas, eep: &fakeEEProfileStore{}}
	// certificate_authority_id additionally needs the profile's availability
	// check, so its cases get a real (unconstrained) profile
	svcWithProfile := &Service{providers: providers, cas: cas, eep: &fakeEEProfileStore{profile: &eeProfilePB.EndEntityProfile{}}}
	current := &eePB.EndEntity{
		ProviderId:             "x509",
		CertificateAuthorityId: caID.String(),
	}

	valid, err := anypb.New(&x509v1.EndEntityConfig{})
	assert.NoError(t, err)
	invalid, err := anypb.New(&eeProfilePB.EndEntityProfile{})
	assert.NoError(t, err)

	// provider_config alone in the mask still reaches the provider
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{ProviderConfig: valid}, &fieldmaskpb.FieldMask{Paths: []string{"provider_config"}})
	assert.NoError(t, err)
	err = svc.validateOverlayConstraints(ctx, current, &eePB.EndEntity{ProviderConfig: invalid}, &fieldmaskpb.FieldMask{Paths: []string{"provider_config"}})
	assert.Error(t, err)

	// switching to a certificate authority of another provider family is
	// rejected — issuance would fail the same provider_id match
	err = svcWithProfile.validateOverlayConstraints(ctx, current, &eePB.EndEntity{CertificateAuthorityId: otherProviderCAID.String()}, &fieldmaskpb.FieldMask{Paths: []string{"certificate_authority_id"}})
	assert.ErrorContains(t, err, "provider does not match")

	// an unknown certificate authority surfaces its lookup error
	err = svcWithProfile.validateOverlayConstraints(ctx, current, &eePB.EndEntity{CertificateAuthorityId: uuid.Must(uuid.NewV7()).String()}, &fieldmaskpb.FieldMask{Paths: []string{"certificate_authority_id"}})
	assert.ErrorContains(t, err, "not found")

	// a CA-less entity falls back to its own provider_id for validation
	caLess := &eePB.EndEntity{ProviderId: "x509"}
	err = svc.validateOverlayConstraints(ctx, caLess, &eePB.EndEntity{ProviderConfig: invalid}, &fieldmaskpb.FieldMask{Paths: []string{"provider_config"}})
	assert.Error(t, err)
}
