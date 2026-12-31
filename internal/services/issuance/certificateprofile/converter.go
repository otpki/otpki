package certificateprofile

import (
	"context"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/oopsie"
	profilepb "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/pkg/localhelpers"
	"github.com/otpki/otpki/pkg/pgx/utils"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func ModelToProto(prof *sqlDB.CertificateProfile, allowedCertificateAuthorityIDs, publisherIDs []uuid.UUID) (*profilepb.CertificateProfile, error) {
	providerConfig := &anypb.Any{}
	if err := proto.Unmarshal(prof.ProviderConfig, providerConfig); err != nil {
		return nil, err
	}

	native := &profilepb.CertificateProfileNative{
		Id:                                prof.ID,
		Name:                              prof.Name,
		Description:                       prof.Description,
		Purpose:                           profilepb.CertificateProfilePurpose(prof.Purpose),
		CreatedAt:                         prof.CreatedAt.Time,
		UpdatedAt:                         prof.UpdatedAt.Time,
		ValidityDuration:                  prof.ValidityDuration,
		ValidityEndDate:                   prof.ValidityEndDate.Time,
		ValidityOffset:                    prof.ValidityOffset,
		AllowValidityOverride:             prof.AllowValidityOverride,
		AllowExpiredValidityEndDate:       prof.AllowExpiredValidityEndDate,
		ForbiddenExpirationDays:           utils.ConvertSlice[int32, profilepb.DayOfWeek](prof.ForbiddenExpirationDays),
		ExpirationAdjustmentDirection:     profilepb.ExpirationAdjustmentDirection(prof.ExpirationAdjustmentDirection),
		EphemeralCertificate:              prof.EphemeralCertificate,
		AllowedCertificateAuthorityIds:    allowedCertificateAuthorityIDs,
		AddEditEndEntityApprovalProfileId: prof.AddEditEndEntityApprovalProfileID,
		RevocationApprovalProfileId:       prof.RevocationApprovalProfileID,
		KeyRecoveryApprovalProfileId:      prof.KeyRecoveryApprovalProfileID,
		PublisherIds:                      publisherIDs,
		ProviderId:                        prof.ProviderID,
		ProviderConfig:                    providerConfig,
	}
	return native.ToProto()
}

func ProtoToModel(ctx context.Context, prof *profilepb.CertificateProfile) (*sqlDB.CertificateProfile, error) {
	native, err := prof.ToNative()
	if err != nil {
		return nil, ErrCertificateProfileInvalidData.Wrap(ctx, err)
	}
	if native == nil {
		return nil, invalidProfile(ctx, "certificate profile is required")
	}

	providerConfig := native.ProviderConfig
	if providerConfig == nil {
		providerConfig = &anypb.Any{}
	}
	providerConfigData, err := proto.Marshal(providerConfig)
	if err != nil {
		return nil, ErrCertificateProfileInvalidData.Wrapf(ctx, err, "marshaling certificate profile provider config")
	}

	return &sqlDB.CertificateProfile{
		ID:                                native.Id,
		Name:                              native.Name,
		Description:                       native.Description,
		Purpose:                           int32(native.Purpose),
		ValidityDuration:                  native.ValidityDuration,
		ValidityEndDate:                   utils.PGXTimestamptz(&native.ValidityEndDate),
		ValidityOffset:                    native.ValidityOffset,
		AllowValidityOverride:             native.AllowValidityOverride,
		AllowExpiredValidityEndDate:       native.AllowExpiredValidityEndDate,
		ForbiddenExpirationDays:           utils.ConvertSlice[profilepb.DayOfWeek, int32](native.ForbiddenExpirationDays),
		ExpirationAdjustmentDirection:     int32(native.ExpirationAdjustmentDirection),
		EphemeralCertificate:              native.EphemeralCertificate,
		AddEditEndEntityApprovalProfileID: native.AddEditEndEntityApprovalProfileId,
		RevocationApprovalProfileID:       native.RevocationApprovalProfileId,
		KeyRecoveryApprovalProfileID:      native.KeyRecoveryApprovalProfileId,
		ProviderID:                        native.ProviderId,
		ProviderConfig:                    providerConfigData,
	}, nil
}

func invalidProfile(ctx context.Context, message string) error {
	return ErrCertificateProfileInvalidData.
		Public(message).
		New(ctx, message)
}

func ValidateProfile(
	ctx context.Context,
	prof *profilepb.CertificateProfile,
	updateMask *fieldmaskpb.FieldMask,
	getExisting func(context.Context) (*profilepb.CertificateProfile, error),
	providers map[sdk.ID]sdk.Provider,
) error {
	if prof == nil {
		return invalidProfile(ctx, "certificate profile is required")
	}
	if updateMask != nil {
		if getExisting == nil {
			return oopsie.In(ServiceName).New(ctx, "stored profile lookup required to validate partial update")
		}
		existing, err := getExisting(ctx)
		if err != nil {
			return err
		}
		prof, err = localhelpers.ApplyMaskedFields(existing, prof, updateMask)
		if err != nil {
			return ErrCertificateProfileInvalidData.Wrap(ctx, err)
		}
	}
	if len(prof.ForbiddenExpirationDays) >= 7 {
		return invalidProfile(ctx, "at least one day must be allowed for certificate expiration")
	}

	providerID, err := sdk.ParseID(prof.GetProviderId())
	if err != nil {
		return ErrCertificateProfileInvalidData.Wrap(ctx, err)
	}
	provider, ok := providers[providerID]
	if !ok || provider == nil {
		return ErrCertificateProfileInvalidData.Errorf(ctx, "certificate authority provider %q is not registered", prof.GetProviderId())
	}
	if err := provider.ValidateCertificateProfile(ctx, prof); err != nil {
		return ErrCertificateProfileInvalidData.Wrap(ctx, err)
	}

	return nil
}

func ModelToProtoWithAdditionalData(prof *sqlDB.CertificateProfile, additionalData map[string]any) (*profilepb.CertificateProfile, error) {
	allowedCertificateAuthorityIDs := utils.AnySliceToSlice[uuid.UUID](additionalData["allowed_certificate_authority_ids"])
	publisherIDs := utils.AnySliceToSlice[uuid.UUID](additionalData["publisher_ids"])
	return ModelToProto(prof, allowedCertificateAuthorityIDs, publisherIDs)
}
