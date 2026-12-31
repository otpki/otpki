package local

import (
	"context"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/internal/services/issuance/endentity"
	"github.com/otpki/pgprotopaginate/paginate"
	"github.com/samber/oops"
)

func (s *Store) ImportEndEntities(ctx context.Context, page []*eePB.EndEntity, _ bool) (int64, error) {
	rows := make([]sqlDB.MassInsertEndEntityBatchParams, 0, len(page))
	publishers := make([]sqlDB.MassInsertEndEntityPublishersBatchParams, 0)
	for _, value := range page {
		model, err := endentity.ProtoToModel(ctx, value, false)
		if err != nil {
			return 0, err
		}
		if model.EndEntityProfileID == uuid.Nil {
			return 0, endentity.ErrEndEntityInvalidData.New(ctx, "end entity profile is required")
		}
		if err := endentity.EncryptPassword(ctx, s.envCryptoSvc, model); err != nil {
			return 0, err
		}
		rows = append(rows, convertEndEntityForImport(model))
		for _, publisherID := range value.GetPublisherIdsUUID() {
			publishers = append(publishers, sqlDB.MassInsertEndEntityPublishersBatchParams{
				EndEntityID: model.ID,
				PublisherID: publisherID,
			})
		}
	}

	count, err := s.db.MassInsertEndEntityBatch(ctx, rows)
	if err != nil {
		return 0, err
	}
	if _, err := s.db.MassInsertEndEntityPublishersBatch(ctx, publishers); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Store) ExportEndEntities(ctx context.Context, query *queryv1.PaginationRequest) ([]*eePB.EndEntity, *queryv1.PaginationResponse, error) {
	joinConfig := &paginate.ExtendedJoinConfig{
		AdditionalColumns: []string{
			"COALESCE((SELECT ARRAY_AGG(publisher_id ORDER BY publisher_id) FROM end_entity_publishers WHERE end_entity_id = end_entities.id), '{}')::uuid[] AS publisher_ids",
		},
	}
	return paginate.ProtoPaginateExtended(ctx, s.db.Conn(), nil, "end_entities", query, func(model *sqlDB.EndEntity, additionalData map[string]any) (*eePB.EndEntity, error) {
		if err := endentity.DecryptPassword(ctx, s.envCryptoSvc, model); err != nil {
			return nil, oops.In(endentity.ServiceName).Wrapf(err, "decrypting password for end entity %s", model.ID)
		}
		result, err := endentity.ModelToProtoWithAdditionalData(model, additionalData)
		if err != nil {
			return nil, oops.In(endentity.ServiceName).Wrapf(err, "converting end entity %s to proto", model.ID)
		}
		return result, nil
	}, joinConfig)
}

func convertEndEntityForImport(model *sqlDB.EndEntity) sqlDB.MassInsertEndEntityBatchParams {
	return sqlDB.MassInsertEndEntityBatchParams{
		ID:                      model.ID,
		CreatedAt:               model.CreatedAt,
		UpdatedAt:               model.UpdatedAt,
		LoginID:                 model.LoginID,
		DisplayName:             model.DisplayName,
		Status:                  model.Status,
		Email:                   model.Email,
		Password:                model.Password,
		PasswordClear:           model.PasswordClear,
		Description:             model.Description,
		KeyRecoverable:          model.KeyRecoverable,
		EndEntityProfileID:      model.EndEntityProfileID,
		CertificateProfileID:    model.CertificateProfileID,
		CertificateAuthorityID:  model.CertificateAuthorityID,
		ValidityStartTimeOffset: model.ValidityStartTimeOffset,
		ValidityStartDate:       model.ValidityStartDate,
		ValidityEndTimeOffset:   model.ValidityEndTimeOffset,
		ValidityEndDate:         model.ValidityEndDate,
		RemainingRequests:       model.RemainingRequests,
		ProviderID:              model.ProviderID,
		ProviderConfig:          model.ProviderConfig,
	}
}

// ImportEndEntityKeyRecoveryData imports archived keys. Exported payloads
// carry decrypted PKCS#8 material (like cleartext passwords), which is
// re-encrypted with the environment token on import.
func (s *Store) ImportEndEntityKeyRecoveryData(ctx context.Context, page []*eePB.EndEntityKeyRecoveryData, dryRun bool) (int64, error) {
	rows := make([]sqlDB.MassInsertEndEntityKeyRecoveryDataBatchParams, 0, len(page))
	for _, value := range page {
		model, err := endentity.KeyRecoveryDataProtoToModel(ctx, value)
		if err != nil {
			return 0, err
		}
		if len(model.KeyData) == 0 {
			return 0, endentity.ErrEndEntityInvalidData.New(ctx, "key recovery data requires key material")
		}
		model.KeyData, err = envcrypto.EncryptBytes(ctx, model.KeyData, s.envCryptoSvc, "end entity key recovery data")
		if err != nil {
			return 0, err
		}
		rows = append(rows, sqlDB.MassInsertEndEntityKeyRecoveryDataBatchParams{
			ID:            model.ID,
			CreatedAt:     model.CreatedAt,
			EndEntityID:   model.EndEntityID,
			CertificateID: model.CertificateID,
			KeyType:       model.KeyType,
			KeyData:       model.KeyData,
		})
	}
	if dryRun {
		return int64(len(rows)), nil
	}
	return s.db.MassInsertEndEntityKeyRecoveryDataBatch(ctx, rows)
}

func (s *Store) ExportEndEntityKeyRecoveryData(ctx context.Context, query *queryv1.PaginationRequest) ([]*eePB.EndEntityKeyRecoveryData, *queryv1.PaginationResponse, error) {
	return paginate.ProtoPaginate(ctx, s.db.Conn(), nil, "end_entity_key_recovery_data", query, func(model *sqlDB.EndEntityKeyRecoveryDatum) (*eePB.EndEntityKeyRecoveryData, error) {
		keyData, err := envcrypto.DecryptBytes(ctx, model.KeyData, s.envCryptoSvc, "end entity key recovery data")
		if err != nil {
			return nil, oops.In(endentity.ServiceName).Wrapf(err, "decrypting key recovery data %s", model.ID)
		}
		result, err := endentity.KeyRecoveryDataModelToProto(model, keyData)
		if err != nil {
			return nil, oops.In(endentity.ServiceName).Wrapf(err, "converting key recovery data %s to proto", model.ID)
		}
		return result, nil
	})
}
