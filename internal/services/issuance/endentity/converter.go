package endentity

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/password"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/pkg/pgx/utils"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func ModelToProto(model *sqlDB.EndEntity, publisherIDs []uuid.UUID) (*eePB.EndEntity, error) {
	var providerConfig *anypb.Any
	if len(model.ProviderConfig) > 0 {
		providerConfig = &anypb.Any{}
		if err := proto.Unmarshal(model.ProviderConfig, providerConfig); err != nil {
			return nil, err
		}
	}

	native := &eePB.EndEntityNative{
		Id:                      model.ID,
		LoginId:                 model.LoginID,
		DisplayName:             model.DisplayName,
		Status:                  eePB.EndEntityStatus(model.Status),
		Email:                   model.Email,
		Password:                model.Password,
		PasswordClear:           string(model.PasswordClear),
		Description:             model.Description,
		KeyRecoverable:          model.KeyRecoverable,
		EndEntityProfileId:      model.EndEntityProfileID,
		CertificateProfileId:    model.CertificateProfileID,
		CertificateAuthorityId:  model.CertificateAuthorityID,
		PublisherIds:            publisherIDs,
		CreatedAt:               model.CreatedAt.Time,
		UpdatedAt:               model.UpdatedAt.Time,
		ValidityStartTimeOffset: model.ValidityStartTimeOffset,
		ValidityStartDate:       model.ValidityStartDate.Time,
		ValidityEndTimeOffset:   model.ValidityEndTimeOffset,
		ValidityEndDate:         model.ValidityEndDate.Time,
		RemainingRequests:       model.RemainingRequests,
		ProviderId:              model.ProviderID,
		ProviderConfig:          providerConfig,
	}
	result, err := native.ToProto()
	if err != nil {
		return nil, err
	}
	if !model.ValidityStartDate.Valid {
		result.ValidityStartDate = nil
	}
	if !model.ValidityEndDate.Valid {
		result.ValidityEndDate = nil
	}
	return result, nil
}

func ModelToProtoWithAdditionalData(model *sqlDB.EndEntity, additionalData map[string]any) (*eePB.EndEntity, error) {
	publisherIDs := utils.AnySliceToSlice[uuid.UUID](additionalData["publisher_ids"])
	return ModelToProto(model, publisherIDs)
}

func ProtoToModel(ctx context.Context, value *eePB.EndEntity, hashPassword bool) (*sqlDB.EndEntity, error) {
	native, err := value.ToNative()
	if err != nil {
		return nil, ErrEndEntityInvalidData.Wrapf(ctx, err, "parsing end entity proto")
	}

	passwordValue := native.Password
	// Get responses carry the stored hash. Preserve it so a value echoed back
	// on update isn't double-hashed; only hash newly supplied passwords.
	if hashPassword && !strings.HasPrefix(passwordValue, "$argon2id$") {
		passwordValue, err = password.HashPassword(native.Password)
		if err != nil {
			return nil, ErrEndEntityInvalidData.Wrapf(ctx, err, "hashing end entity password")
		}
	}

	providerConfig, err := proto.Marshal(native.ProviderConfig)
	if err != nil {
		return nil, ErrEndEntityInvalidData.Wrapf(ctx, err, "marshaling end entity provider config")
	}
	if providerConfig == nil {
		// provider_config is NOT NULL; an absent config is stored as empty
		// bytes, which modelToProto reads back as a nil Any.
		providerConfig = []byte{}
	}

	return &sqlDB.EndEntity{
		ID:                      native.Id,
		CreatedAt:               utils.PGXTimestamptz(timestampTime(value.CreatedAt)),
		UpdatedAt:               utils.PGXTimestamptz(timestampTime(value.UpdatedAt)),
		LoginID:                 native.LoginId,
		DisplayName:             native.DisplayName,
		Status:                  int32(native.Status),
		Email:                   native.Email,
		Password:                passwordValue,
		PasswordClear:           []byte(native.PasswordClear),
		Description:             native.Description,
		KeyRecoverable:          native.KeyRecoverable,
		EndEntityProfileID:      native.EndEntityProfileId,
		CertificateProfileID:    native.CertificateProfileId,
		CertificateAuthorityID:  native.CertificateAuthorityId,
		ValidityStartTimeOffset: native.ValidityStartTimeOffset,
		ValidityStartDate:       utils.PGXTimestamptz(timestampTime(value.ValidityStartDate)),
		ValidityEndTimeOffset:   native.ValidityEndTimeOffset,
		ValidityEndDate:         utils.PGXTimestamptz(timestampTime(value.ValidityEndDate)),
		RemainingRequests:       native.RemainingRequests,
		ProviderID:              native.ProviderId,
		ProviderConfig:          providerConfig,
	}, nil
}

func timestampTime(value *timestamppb.Timestamp) *time.Time {
	if value == nil || !value.IsValid() || value.AsTime().IsZero() {
		return nil
	}
	result := value.AsTime()
	return &result
}

// KeyRecoveryDataModelToProto converts a stored recovery row. keyData is the
// PKCS#8 material to expose on the proto; pass nil to strip key material from
// ordinary reads.
func KeyRecoveryDataModelToProto(model *sqlDB.EndEntityKeyRecoveryDatum, keyData []byte) (*eePB.EndEntityKeyRecoveryData, error) {
	native := &eePB.EndEntityKeyRecoveryDataNative{
		Id:            model.ID,
		EndEntityId:   model.EndEntityID,
		CertificateId: model.CertificateID,
		KeyType:       keyPB.KeyType(model.KeyType),
		KeyData:       keyData,
		CreatedAt:     model.CreatedAt.Time,
		UpdatedAt:     model.UpdatedAt.Time,
	}
	return native.ToProto()
}

// KeyRecoveryDataProtoToModel converts a recovery record into a model. The
// caller is responsible for encrypting KeyData before persisting.
func KeyRecoveryDataProtoToModel(ctx context.Context, value *eePB.EndEntityKeyRecoveryData) (*sqlDB.EndEntityKeyRecoveryDatum, error) {
	native, err := value.ToNative()
	if err != nil {
		return nil, ErrEndEntityInvalidData.Wrapf(ctx, err, "parsing end entity key recovery data proto")
	}
	return &sqlDB.EndEntityKeyRecoveryDatum{
		ID:            native.Id,
		EndEntityID:   native.EndEntityId,
		CertificateID: native.CertificateId,
		KeyType:       int32(native.KeyType),
		KeyData:       native.KeyData,
		CreatedAt:     utils.PGXTimestamptz(timestampTime(value.CreatedAt)),
		UpdatedAt:     utils.PGXTimestamptz(timestampTime(value.UpdatedAt)),
	}, nil
}
