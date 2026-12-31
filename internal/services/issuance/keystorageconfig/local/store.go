package local

import (
	"context"
	"errors"
	"slices"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/otpki/otpki-pkg/oopsie"
	kscPB "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/internal/services/issuance/keystorageconfig"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store struct {
	db              database.Querier
	activationStore *keystorageconfig.ActivationStore
	envCryptoSvc    envcrypto.Service
}

func NewStore(db database.Querier, activationStore *keystorageconfig.ActivationStore, envCryptoSvc envcrypto.Service) *Store {
	return &Store{db: db, activationStore: activationStore, envCryptoSvc: envCryptoSvc}
}

func (s *Store) GetKeyStorageConfig(ctx context.Context, id uuid.UUID) (*kscPB.KeyStorageConfig, error) {
	row, err := s.db.SelectKeyStorageConfig(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, keystorageconfig.ErrKeyStorageConfigNotFound.Wrapf(ctx, err, "selecting key storage config %s", id)
		}
		return nil, oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "selecting key storage config %s", id)
	}
	return s.modelToProto(ctx, &row.KeyStorageConfig, row.CryptoKeyID)
}

func (s *Store) GetKeyStorageConfigForUpdate(ctx context.Context, q database.Querier, id uuid.UUID) (*kscPB.KeyStorageConfig, error) {
	row, err := q.SelectKeyStorageConfigForUpdate(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, keystorageconfig.ErrKeyStorageConfigNotFound.Wrapf(ctx, err, "selecting key storage config %s", id)
		}
		return nil, oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "selecting key storage config %s", id)
	}
	return s.modelToProto(ctx, &row.KeyStorageConfig, row.CryptoKeyID)
}

func (s *Store) modelToProto(ctx context.Context, keyStorageConfigModel *sqlDB.KeyStorageConfig, cryptoKeyID uuid.NullUUID) (*kscPB.KeyStorageConfig, error) {
	if err := envcrypto.DecryptFields(ctx, keyStorageConfigModel, s.envCryptoSvc, keystorageconfig.EncryptedKeyStorageConfigFields); err != nil {
		return nil, oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "decrypting key storage config %s", keyStorageConfigModel.ID)
	}
	proto, err := keystorageconfig.ModelToProto(keyStorageConfigModel, cryptoKeyID)
	if err != nil {
		return nil, oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "converting key storage config %s to proto", keyStorageConfigModel.ID)
	}
	if _, isActivated, err := s.activationStore.Get(ctx, proto.GetIdUUID()); err == nil && isActivated {
		proto.IsActivated = true
	}
	return proto, nil
}

func (s *Store) UpdateKeyStorageConfig(ctx context.Context, config *kscPB.KeyStorageConfig, updateMask *fieldmaskpb.FieldMask) error {
	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "starting key storage config update transaction")
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()
	qtx := s.db.WithTx(tx)

	current, err := s.GetKeyStorageConfigForUpdate(ctx, qtx, config.GetIdUUID())
	if err != nil {
		return err
	}
	config.PluginData = current.PluginData
	if err := s.UpdateKeyStorageConfigLocked(ctx, qtx, config, updateMask); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "committing key storage config update transaction")
	}
	return nil
}

func (s *Store) UpdateKeyStorageConfigLocked(ctx context.Context, q database.Querier, config *kscPB.KeyStorageConfig, updateMask *fieldmaskpb.FieldMask) error {
	model, err := keystorageconfig.ProtoToModel(config)
	if err != nil {
		return keystorageconfig.ErrKeyStorageConfigInvalidData.Wrap(ctx, err)
	}
	if err := envcrypto.EncryptFields(ctx, model, s.envCryptoSvc, keystorageconfig.EncryptedKeyStorageConfigFields); err != nil {
		return oopsie.In(keystorageconfig.ServiceName).Wrap(ctx, err)
	}
	// when auto activation is disable, ensure we also clear any stored activation code
	if updateMask == nil || slices.Contains(updateMask.Paths, "auto_activation") {
		if !model.AutoActivation {
			model.AutoActivationCode = []byte{}
			// if the update mask was set but did not include auto activation code, add it
			if updateMask != nil && !slices.Contains(updateMask.Paths, "auto_activation_code") {
				updateMask.Paths = append(updateMask.Paths, "auto_activation_code")
			}
		}
	}
	// cannot update crypto key ID, so no complex update param needed
	_, err = q.UpdateKeyStorageConfig(
		ctx,
		sqlDB.KeyStorageConfigToUpdateParams(model, updateMask),
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return keystorageconfig.ErrKeyStorageConfigNotFound.Wrapf(ctx, err, "updating key storage config %s", config.Id)
		}
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return keystorageconfig.ErrKeyStorageConfigAlreadyExists.Wrap(ctx, err)
		}
		return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "updating key storage config %s", config.Id)
	}
	return nil
}

func (s *Store) DeleteKeyStorageConfig(ctx context.Context, id uuid.UUID) error {
	if err := s.db.DeleteKeyStorageConfig(ctx, id); err != nil {
		return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "deleting key storage config %s", id)
	}
	return nil
}

func (s *Store) GetKeyStorageConfigList(ctx context.Context, query *queryPB.PaginationRequest) ([]*kscPB.KeyStorageConfig, *queryPB.PaginationResponse, error) {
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

	data, meta, err := paginate.ProtoPaginateExtended(
		ctx,
		s.db.Conn(),
		nil,
		"key_storage_configs",
		query,
		func(model *sqlDB.KeyStorageConfig, additionalData map[string]any) (*kscPB.KeyStorageConfig, error) {
			if err := envcrypto.DecryptFields(ctx, model, s.envCryptoSvc, keystorageconfig.EncryptedKeyStorageConfigFields); err != nil {
				return nil, err
			}
			return keystorageconfig.ModelToProtoWithAdditionalData(model, additionalData)
		},

		joinConfig,
	)
	if err != nil {
		return nil, nil, oopsie.In(keystorageconfig.ServiceName).Wrap(ctx, err)
	}
	if len(data) == 0 {
		return data, meta, nil
	}

	activated, err := s.activationStore.ActivatedIDs(ctx)
	if err != nil {
		return nil, nil, oopsie.In(keystorageconfig.ServiceName).Wrap(ctx, err)
	}
	for i := range data {
		data[i].IsActivated = activated[data[i].GetIdUUID()]
	}

	return data, meta, nil
}
