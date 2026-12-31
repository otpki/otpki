package endentityprofile

import (
	profilepb "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	sdkissuance "github.com/otpki/otpki/pkg/sdk/issuance"
	x509plugin "github.com/otpki/otpki/plugins/certificateauthority/x509"
	x509ca "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

// EmptyProfile returns the canonical definition of the bootstrapped "empty"
// end entity profile. a real profile that imposes no constraints on the end
// entities that use it, beyond requiring permission to access the profile
// object itself. It is inserted idempotently at app startup under a stable ID
// so every replica converges on the same row.
//
// Enrollment through this profile follows the normal issuance lifecycle: each
// end entity gets a single request and transitions to GENERATED once it is
// consumed. Renewal is not enabled. an administrator must set the entity back
// to NEW to allow it to enroll again.
func EmptyProfile() (*profilepb.EndEntityProfile, error) {
	// Empty DN/SAN slot lists are interpreted as unconstrained passthrough
	// the use_* flags retain entity-provided name constraints and custom
	// certificate extensions.
	providerConfig, err := anypb.New(&x509ca.EndEntityProfileConfig{
		UseNameConstraintsPermitted: true,
		UseNameConstraintsExcluded:  true,
		UseCustomCertificateExts:    true,
	})
	if err != nil {
		return nil, err
	}
	return &profilepb.EndEntityProfile{
		Id:          sdkissuance.EmptyEndEntityProfileID.String(),
		Name:        sdkissuance.EmptyEndEntityProfileName,
		Description: "Bootstrapped end entity profile without constraints. Requires permission to access this profile object.",

		UseEmail:              true,
		EmailDomainModifiable: true,

		UseValidityStartTime:        true,
		ValidityStartTimeModifiable: true,
		UseValidityEndTime:          true,
		ValidityEndTimeModifiable:   true,

		AllowedRequests: 1,

		ProviderId:     string(x509plugin.ID),
		ProviderConfig: providerConfig,
	}, nil
}
