package local

import (
	"context"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	kscPB "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/internal/services/issuance/keystorageconfig"
	"github.com/otpki/otpki/pkg/pgx/utils"
	"github.com/otpki/pgprotopaginate/paginate"
)

func (s *Store) ImportKeyStorageConfigs(ctx context.Context, page []*kscPB.KeyStorageConfig, _ bool) (int64, error) {
	all := make([]sqlDB.MassInsertKeyStoreConfigBatchParams, 0, len(page))
	keys := make([]sqlDB.MassInsertKeyStoreCryptoKeysBatchParams, 0, len(page))
	for _, v := range page {
		params, err := convertForImport(ctx, v, s.envCryptoSvc)
		if err != nil {
			return 0, err
		}
		all = append(all, *params)

		keyParams := convertKeyForImport(v)
		if keyParams == nil {
			continue
		}
		keys = append(keys, *keyParams)
	}

	n, err := s.db.MassInsertKeyStoreConfigBatch(ctx, all)
	if err != nil {
		return 0, err
	}
	if len(keys) > 0 {
		if _, err := s.db.MassInsertKeyStoreCryptoKeysBatch(ctx, keys); err != nil {
			return 0, err
		}
	}
	return n, nil
}

func (s *Store) ExportKeyStorageConfigs(ctx context.Context, query *queryv1.PaginationRequest) ([]*kscPB.KeyStorageConfig, *queryv1.PaginationResponse, error) {
	joinConfig := &paginate.ExtendedJoinConfig{
		AdditionalColumns: []string{
			"key_storage_config_crypto_keys.crypto_key_id AS crypto_key_id",
		},
		Joins: []string{
			"LEFT JOIN key_storage_config_crypto_keys ON key_storage_config_crypto_keys.key_storage_config_id = key_storage_configs.id",
		},
		AdditionalColumnTypes: map[string]any{
			"crypto_key_id": uuid.NullUUID{},
		},
	}

	return paginate.ProtoPaginateExtended(ctx, s.db.Conn(), nil, "key_storage_configs", query,
		func(model *sqlDB.KeyStorageConfig, additionalData map[string]any) (*kscPB.KeyStorageConfig, error) {
			if err := envcrypto.DecryptFields(ctx, model, s.envCryptoSvc, keystorageconfig.EncryptedKeyStorageConfigFields); err != nil {
				return nil, err
			}
			return keystorageconfig.ModelToProtoWithAdditionalData(model, additionalData)
		},
		joinConfig)
}

func convertForImport(ctx context.Context, p *kscPB.KeyStorageConfig, envCryptoSvc envcrypto.Service) (*sqlDB.MassInsertKeyStoreConfigBatchParams, error) {
	model, err := keystorageconfig.ProtoToModel(p)
	if err != nil {
		return nil, err
	}
	model.CreatedAt = utils.PGXTimestamptz(new(p.GetCreatedAt().AsTime()))
	// Encrypt at rest else we fail to decrypt when read back
	if err := envcrypto.EncryptFields(ctx, model, envCryptoSvc, keystorageconfig.EncryptedKeyStorageConfigFields); err != nil {
		return nil, err
	}
	return &sqlDB.MassInsertKeyStoreConfigBatchParams{
		ID:                     model.ID,
		CreatedAt:              model.CreatedAt,
		Name:                   model.Name,
		Description:            model.Description,
		KeyDriverType:          model.KeyDriverType,
		ConfigData:             model.ConfigData,
		PluginData:             model.PluginData,
		EnableActivation:       model.EnableActivation,
		AutoActivation:         model.AutoActivation,
		AutoActivationCode:     model.AutoActivationCode,
		VerifyActivation:       model.VerifyActivation,
		ActivationCodeToVerify: model.ActivationCodeToVerify,
	}, nil
}

func convertKeyForImport(p *kscPB.KeyStorageConfig) *sqlDB.MassInsertKeyStoreCryptoKeysBatchParams {
	if !p.GetCryptoKeyIdUUID().Valid {
		return nil // Nothing to insert
	}
	return &sqlDB.MassInsertKeyStoreCryptoKeysBatchParams{
		KeyStorageConfigID: p.GetIdUUID(),
		CryptoKeyID:        p.GetCryptoKeyIdUUID().UUID,
	}
}
