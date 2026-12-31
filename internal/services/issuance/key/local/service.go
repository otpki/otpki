package local

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/otpki/otpki-pkg/cryptoenvelope"
	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki-pkg/oopsie"
	"github.com/otpki/otpki-pkg/password"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	kscPB "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	pluginPB "github.com/otpki/otpki/gen/otpki/public/plugin/key_driver/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/issuance/key"
	"github.com/otpki/otpki/internal/services/issuance/keystorageconfig"
	"github.com/otpki/otpki/pkg/sdk/plugin/keydriver"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Service struct {
	db               database.Querier
	kscStore         keystorageconfig.Store
	kscLockingStore  keystorageconfig.LockingStore
	keyDriverPlugins map[keydriver.ID]keydriver.Plugin
	dekCache         *lru.Cache[string, []byte]
	activationStore  *keystorageconfig.ActivationStore
	// reconcileActivationLoss reconciles a config's activation state when the
	// key driver reports the stored credential can no longer authenticate
	// the key storage config service owns the teardown and reactivation logic
	reconcileActivationLoss func(ctx context.Context, keyStorageConfig *kscPB.KeyStorageConfig, opErr error)
}

const dekCacheSize = 256

func NewService(db database.Querier, kscStore keystorageconfig.Store, kscLockingStore keystorageconfig.LockingStore, keyDriverPlugins map[keydriver.ID]keydriver.Plugin, activationStore *keystorageconfig.ActivationStore, reconcileActivationLoss func(ctx context.Context, keyStorageConfig *kscPB.KeyStorageConfig, opErr error)) *Service {
	cache, err := lru.New[string, []byte](dekCacheSize)
	if err != nil {
		cache = nil
	}
	return &Service{
		db:                      db,
		kscStore:                kscStore,
		kscLockingStore:         kscLockingStore,
		keyDriverPlugins:        keyDriverPlugins,
		dekCache:                cache,
		activationStore:         activationStore,
		reconcileActivationLoss: reconcileActivationLoss,
	}
}

func (s *Service) CreateKey(ctx context.Context, keyReq *keyPB.Key) (uuid.UUID, error) {
	return s.persistNewKey(ctx, keyReq, "create", func(plugin keydriver.Plugin, keyInput *keyPB.Key, keyStorageConfig *kscPB.KeyStorageConfig, activationCode string) (*keydriver.KeyModel, *anypb.Any, error) {
		result, err := plugin.CreateKey(ctx, keyInput, keyStorageConfig, activationCode)
		if err != nil {
			return nil, nil, err
		}
		if result == nil {
			return nil, nil, nil
		}
		return result.Key, result.PluginData, nil
	})
}

func (s *Service) ImportKey(ctx context.Context, keyReq *keyPB.Key, format string, material []byte, password string) (uuid.UUID, error) {
	return s.persistNewKey(ctx, keyReq, "import", func(plugin keydriver.Plugin, keyInput *keyPB.Key, keyStorageConfig *kscPB.KeyStorageConfig, activationCode string) (*keydriver.KeyModel, *anypb.Any, error) {
		importer, ok := plugin.(keydriver.Importer)
		if !ok {
			return nil, nil, oopsie.Code(connect.CodeUnimplemented).Public("key driver does not support key import").In(key.ServiceName).Errorf(ctx, "key driver %s does not support key import", keyStorageConfig.KeyDriverType)
		}
		result, err := importer.ImportKey(ctx, keyInput, keyStorageConfig, &keydriver.ImportKeyRequest{
			Format:   format,
			Material: material,
			Password: password,
		}, activationCode)
		if err != nil {
			return nil, nil, err
		}
		if result == nil {
			return nil, nil, nil
		}
		return result.Key, result.PluginData, nil
	})
}

type newKeyOperation func(keydriver.Plugin, *keyPB.Key, *kscPB.KeyStorageConfig, string) (*keydriver.KeyModel, *anypb.Any, error)

func (s *Service) persistNewKey(ctx context.Context, keyReq *keyPB.Key, operation string, run newKeyOperation) (uuid.UUID, error) {
	if keyReq == nil {
		return uuid.Nil, key.ErrKeyInvalidData.New(ctx, "key is required")
	}
	keyInput := proto.CloneOf(keyReq)

	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return uuid.Nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "starting %s key transaction", operation)
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()
	qtx := s.db.WithTx(tx)

	keyStorageConfig, err := s.kscLockingStore.GetKeyStorageConfigForUpdate(ctx, qtx, keyInput.GetKeyStorageConfigIdUUID())
	if err != nil {
		return uuid.Nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "getting key storage config %s for key %s", keyInput.GetKeyStorageConfigIdUUID(), operation)
	}

	if keyInput.KeyDriverType == "" {
		keyInput.KeyDriverType = keyStorageConfig.KeyDriverType
	} else if keyInput.KeyDriverType != keyStorageConfig.KeyDriverType {
		return uuid.Nil, key.ErrKeyInvalidData.Errorf(
			ctx,
			"key driver ID %s does not match key storage config driver ID %s",
			keyInput.KeyDriverType,
			keyStorageConfig.KeyDriverType,
		)
	}

	plugin, err := s.getKeyDriverPlugin(ctx, keyStorageConfig.KeyDriverType)
	if err != nil {
		return uuid.Nil, oopsie.In(key.ServiceName).Wrap(ctx, err)
	}
	activationCode, err := s.getActivationCode(ctx, keyStorageConfig)
	if err != nil {
		return uuid.Nil, oopsie.In(key.ServiceName).Wrap(ctx, err)
	}
	keyModel, pluginData, err := run(plugin, keyInput, keyStorageConfig, activationCode)
	if err != nil {
		s.reconcileActivationLoss(ctx, keyStorageConfig, err)
		action := "importing"
		if operation == "create" {
			action = "creating"
		}
		return uuid.Nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "%s key in driver %s", action, keyStorageConfig.KeyDriverType)
	}
	if keyModel == nil {
		return uuid.Nil, key.ErrKeyInvalidData.New(ctx, "key driver returned no key")
	}

	id, err := s.insertDBKey(ctx, qtx, keyModel, keyStorageConfig)
	if err != nil {
		return uuid.Nil, err
	}
	if err := s.persistReturnedPluginData(ctx, qtx, keyStorageConfig, pluginData); err != nil {
		return uuid.Nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "committing %s key transaction", operation)
	}
	return id, nil
}

func (s *Service) GetKey(ctx context.Context, id uuid.UUID) (key.DataProvider, error) {
	keyModel, keyStorageConfig, err := s.loadKeyData(ctx, id)
	if err != nil {
		return nil, err
	}
	plugin, err := s.getKeyDriverPlugin(ctx, keyStorageConfig.KeyDriverType)
	if err != nil {
		return nil, oopsie.In(key.ServiceName).Wrap(ctx, err)
	}
	code, err := s.getActivationCode(ctx, keyStorageConfig)
	if err != nil {
		return nil, oopsie.In(key.ServiceName).Wrap(ctx, err)
	}
	return key.NewPluginKey(ctx, plugin, keyModel, keyStorageConfig, code, s.reconcileActivationLoss)
}

func (s *Service) DeleteKey(ctx context.Context, id uuid.UUID) error {
	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return oopsie.In(key.ServiceName).Wrapf(ctx, err, "starting delete key transaction")
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()
	qtx := s.db.WithTx(tx)

	fetchedKey, err := qtx.SelectKey(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return key.ErrKeyNotFound.Wrapf(ctx, err, "selecting crypto key %s", id)
		}
		return oopsie.In(key.ServiceName).Wrapf(ctx, err, "selecting crypto key %s", id)
	}

	keyStorageConfig, err := s.kscLockingStore.GetKeyStorageConfigForUpdate(ctx, qtx, fetchedKey.KeyStorageConfigID)
	if err != nil {
		return oopsie.In(key.ServiceName).Wrapf(ctx, err, "getting key storage config %s for key delete", fetchedKey.KeyStorageConfigID)
	}
	keyProto, _, err := s.decryptKeyModelToProtoWithConfig(ctx, &fetchedKey, keyStorageConfig)
	if err != nil {
		return oopsie.In(key.ServiceName).Wrapf(ctx, err, "loading key data for key %s", id)
	}
	keyModel := &keydriver.KeyModel{
		KeyInfo:   keyProto,
		PublicKey: fetchedKey.PublicKeyData,
	}
	plugin, err := s.getKeyDriverPlugin(ctx, keyStorageConfig.KeyDriverType)
	if err != nil {
		return oopsie.In(key.ServiceName).Wrap(ctx, err)
	}
	code, err := s.getActivationCode(ctx, keyStorageConfig)
	if err != nil {
		return oopsie.In(key.ServiceName).Wrap(ctx, err)
	}
	deleteResp, err := plugin.DeleteKey(ctx, keyModel, keyStorageConfig, code)
	if err != nil {
		s.reconcileActivationLoss(ctx, keyStorageConfig, err)
		return oopsie.In(key.ServiceName).Wrapf(ctx, err, "deleting key %s in driver %s", id, keyStorageConfig.KeyDriverType)
	}
	if err := qtx.DeleteKey(ctx, id); err != nil {
		return oopsie.In(key.ServiceName).Wrapf(ctx, err, "deleting key %s", id)
	}
	if deleteResp == nil {
		return key.ErrKeyInvalidData.New(ctx, "key driver returned no delete result")
	}
	if err := s.persistReturnedPluginData(ctx, qtx, keyStorageConfig, deleteResp.PluginData); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return oopsie.In(key.ServiceName).Wrapf(ctx, err, "committing delete key transaction")
	}
	return nil
}

func (s *Service) persistReturnedPluginData(
	ctx context.Context,
	q database.Querier,
	original *kscPB.KeyStorageConfig,
	returned *anypb.Any,
) error {
	if original == nil || returned == nil || proto.Equal(original.PluginData, returned) {
		return nil
	}

	configToUpdate := proto.CloneOf(original)
	configToUpdate.PluginData = returned
	if err := s.kscLockingStore.UpdateKeyStorageConfigLocked(ctx, q, configToUpdate, &fieldmaskpb.FieldMask{Paths: []string{"plugin_data"}}); err != nil {
		return oopsie.In(key.ServiceName).Wrapf(ctx, err, "updating key storage config %s after key operation", original.GetIdUUID())
	}
	return nil
}

func (s *Service) DeleteKeyByConfigID(ctx context.Context, keyConfigID uuid.UUID) error {
	if err := s.db.DeleteKeyByConfigId(ctx, keyConfigID); err != nil {
		return oopsie.In(key.ServiceName).Wrapf(ctx, err, "deleting keys for key storage config %s", keyConfigID)
	}
	return nil
}

func (s *Service) loadKeyData(ctx context.Context, id uuid.UUID) (*keydriver.KeyModel, *kscPB.KeyStorageConfig, error) {
	fetchedKey, err := s.db.SelectKey(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, key.ErrKeyNotFound.Wrapf(ctx, err, "selecting crypto key %s", id)
		}
		return nil, nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "selecting crypto key %s", id)
	}
	keyProto, keyStorageConfig, err := s.decryptKeyModelToProto(ctx, &fetchedKey, nil)
	if err != nil {
		return nil, nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "loading key data for key %s", id)
	}
	pluginKeyModel := &keydriver.KeyModel{
		KeyInfo:   keyProto,
		PublicKey: fetchedKey.PublicKeyData,
	}
	return pluginKeyModel, keyStorageConfig, nil
}

func (s *Service) decryptKeyModelToProto(
	ctx context.Context,
	keyModel *sqlDB.Key,
	keyStorageConfigCache map[uuid.UUID]*kscPB.KeyStorageConfig,
) (*keyPB.Key, *kscPB.KeyStorageConfig, error) {
	keyStorageConfig, err := s.getKeyStorageConfig(ctx, keyModel.KeyStorageConfigID, keyStorageConfigCache)
	if err != nil {
		return nil, nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "getting key storage config %s for key %s", keyModel.KeyStorageConfigID, keyModel.ID)
	}
	return s.decryptKeyModelToProtoWithConfig(ctx, keyModel, keyStorageConfig)
}

func (s *Service) decryptKeyModelToProtoWithConfig(
	ctx context.Context,
	keyModel *sqlDB.Key,
	keyStorageConfig *kscPB.KeyStorageConfig,
) (*keyPB.Key, *kscPB.KeyStorageConfig, error) {
	decryptedConfig, err := s.decryptKeyConfigAtRest(ctx, keyModel.KeyConfigData, keyStorageConfig)
	if err != nil {
		return nil, nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "decrypting key config for key %s", keyModel.ID)
	}
	keyModel.KeyConfigData = decryptedConfig
	keyProto, err := key.ModelToProto(keyModel)
	if err != nil {
		return nil, nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "converting key %s to proto", keyModel.ID)
	}
	return keyProto, keyStorageConfig, nil
}

func (s *Service) getKeyStorageConfig(
	ctx context.Context,
	keyStorageConfigID uuid.UUID,
	keyStorageConfigCache map[uuid.UUID]*kscPB.KeyStorageConfig,
) (*kscPB.KeyStorageConfig, error) {
	if keyStorageConfigCache != nil {
		if cachedConfig, ok := keyStorageConfigCache[keyStorageConfigID]; ok {
			return cachedConfig, nil
		}
	}
	keyStorageConfig, err := s.kscStore.GetKeyStorageConfig(ctx, keyStorageConfigID)
	if err != nil {
		return nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "getting key storage config %s", keyStorageConfigID)
	}
	if keyStorageConfigCache != nil {
		keyStorageConfigCache[keyStorageConfigID] = keyStorageConfig
	}
	return keyStorageConfig, nil
}

func (s *Service) getKeyDriverPlugin(ctx context.Context, driverType string) (keydriver.Plugin, error) {
	driverID, err := keydriver.ParseID(driverType)
	if err != nil {
		return nil, key.ErrKeyInvalidData.Wrapf(ctx, err, "invalid key driver %q", driverType)
	}
	plugin, ok := s.keyDriverPlugins[driverID]
	if !ok || plugin == nil {
		return nil, key.ErrKeyInvalidData.Errorf(ctx, "unsupported key driver %s", driverID)
	}
	return plugin, nil
}

func (s *Service) getActivationCode(ctx context.Context, keyStorageConfig *kscPB.KeyStorageConfig) (string, error) {
	var activationCode string
	// only attempt to get the activation code if its enabled
	if keyStorageConfig.EnableActivation {
		code, activated, err := s.activationStore.Get(ctx, keyStorageConfig.GetIdUUID())
		if err != nil || !activated { // if we failed to get the activation code and activation was enabled, it means we are not activated
			return "", oopsie.Code(connect.CodeFailedPrecondition).Public("key storage configuration is not activated").In(key.ServiceName).Errorf(ctx, "key storage config %s is not activated", keyStorageConfig.GetIdUUID())
		}
		activationCode = code
		if keyStorageConfig.VerifyActivation {
			if valid, err := password.VerifyPassword(code, keyStorageConfig.ActivationCodeToVerify); !valid || err != nil {
				return "", oopsie.Code(connect.CodeInvalidArgument).Public("activation code is invalid").In(key.ServiceName).Errorf(ctx, "invalid activation code for key storage config %s", keyStorageConfig.GetIdUUID())
			}
		}
	}

	return activationCode, nil
}

func (s *Service) insertDBKey(ctx context.Context, q database.Querier, keyToStore *keydriver.KeyModel, keyStorageConfig *kscPB.KeyStorageConfig) (uuid.UUID, error) {
	if len(keyToStore.PublicKey) == 0 {
		return uuid.UUID{}, key.ErrKeyInvalidData.New(ctx, "public key is empty")
	}

	publicKey, err := helpers.UnmarshalPublicKey(keyToStore.PublicKey)
	if err != nil {
		return uuid.UUID{}, key.ErrKeyInvalidData.Wrapf(ctx, err, "unmarshaling public key")
	}

	newKey, err := key.ProtoToModel(keyToStore.KeyInfo)
	if err != nil {
		return uuid.UUID{}, key.ErrKeyInvalidData.Wrap(ctx, err)
	}
	newKey.KeyConfigData, err = s.encryptKeyConfigAtRest(ctx, newKey.KeyConfigData, keyStorageConfig)
	if err != nil {
		return uuid.UUID{}, oopsie.In(key.ServiceName).Wrap(ctx, err)
	}
	newKey.PublicKeyHash, err = helpers.GetKeySHA1Hash(publicKey)
	if err != nil {
		return uuid.UUID{}, oopsie.In(key.ServiceName).Wrapf(ctx, err, "getting public key hash")
	}
	newKey.PublicKeyData = keyToStore.PublicKey
	id, err := q.InsertKey(ctx, sqlDB.KeyToInsertParams(newKey))
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.UUID{}, key.ErrKeyAlreadyExists.Wrap(ctx, err)
		}
		return uuid.UUID{}, oopsie.In(key.ServiceName).Wrap(ctx, err)
	}
	return id, nil
}

func (s *Service) encryptKeyConfigAtRest(ctx context.Context, plain []byte, ksc *kscPB.KeyStorageConfig) ([]byte, error) {
	return s.maybeTransformKeyConfig(ctx, plain, ksc, cryptoenvelope.EncryptWithDEK)
}

func (s *Service) decryptKeyConfigAtRest(ctx context.Context, ciphertext []byte, ksc *kscPB.KeyStorageConfig) ([]byte, error) {
	return s.maybeTransformKeyConfig(ctx, ciphertext, ksc, cryptoenvelope.DecryptWithDEK)
}

type dekTransform func(data, dek []byte) ([]byte, error)

func (s *Service) maybeTransformKeyConfig(
	ctx context.Context,
	data []byte,
	ksc *kscPB.KeyStorageConfig,
	fn dekTransform,
) ([]byte, error) {
	if !hasCryptoKeyID(ksc) || len(data) == 0 {
		return data, nil
	}

	cryptoCfg, err := getKeyStorageCryptoConfig(ctx, ksc)
	if err != nil || cryptoCfg == nil {
		return data, oopsie.In(key.ServiceName).Wrap(ctx, err)
	}

	dek, err := s.unwrapDEK(ctx, ksc, cryptoCfg)
	if err != nil {
		return nil, err
	}
	return fn(data, dek)
}

func getKeyStorageCryptoConfig(
	ctx context.Context,
	keyStorageConfig *kscPB.KeyStorageConfig,
) (*pluginPB.KeyStorageCryptoConfig, error) {
	var cryptoCfg pluginPB.KeyStorageCryptoConfig
	if err := keyStorageConfig.ConfigData.UnmarshalTo(&cryptoCfg); err != nil {
		return nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "unmarshaling key storage crypto config")
	}
	if len(cryptoCfg.WrappedDek) == 0 {
		return nil, nil
	}
	return &cryptoCfg, nil
}

func (s *Service) unwrapDEK(
	ctx context.Context,
	keyStorageConfig *kscPB.KeyStorageConfig,
	cryptoCfg *pluginPB.KeyStorageCryptoConfig,
) ([]byte, error) {
	cryptoKeyID, err := getRequiredCryptoKeyID(ctx, keyStorageConfig)
	if err != nil {
		return nil, oopsie.In(key.ServiceName).Wrap(ctx, err)
	}
	cacheKey := buildDEKCacheKey(keyStorageConfig.GetIdUUID())
	if cachedDEK, ok := s.dekCache.Get(cacheKey); ok && len(cachedDEK) > 0 {
		return cachedDEK, nil
	}

	if cryptoKeyID == uuid.Nil {
		secret, secretErr := cryptoenvelope.PasswordWrapSecretFromEnv()
		if secretErr != nil {
			return nil, oopsie.In(key.ServiceName).Wrap(ctx, secretErr)
		}
		dek, unwrapErr := cryptoenvelope.UnwrapDEKWithPassword(secret, cryptoCfg.WrappedDek)
		if unwrapErr != nil {
			return nil, oopsie.In(key.ServiceName).Wrap(ctx, unwrapErr)
		}
		if s.dekCache != nil && len(dek) > 0 {
			s.dekCache.Add(cacheKey, dek)
		}
		return dek, nil
	}

	cryptoKey, err := s.GetKey(ctx, cryptoKeyID)
	if err != nil {
		return nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "getting crypto key %s to unwrap DEK", cryptoKeyID)
	}
	decrypter, ok := cryptoKey.GetDecrypter()
	if !ok {
		return nil, key.ErrKeyInvalidData.Errorf(ctx, "crypto key %s does not support decryption", cryptoKeyID)
	}
	dek, err := decrypter.Decrypt(rand.Reader, cryptoCfg.WrappedDek, &rsa.OAEPOptions{Hash: crypto.SHA256})
	if err != nil {
		return nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "unwrap DEK with crypto key %s", cryptoKeyID)
	}
	if len(dek) > 0 {
		s.dekCache.Add(cacheKey, dek)
	}
	return dek, nil
}

func buildDEKCacheKey(keyStorageConfigID uuid.UUID) string {
	return keyStorageConfigID.String()
}

func hasCryptoKeyID(keyStorageConfig *kscPB.KeyStorageConfig) bool {
	return keyStorageConfig != nil && keyStorageConfig.CryptoKeyId != nil
}

func getRequiredCryptoKeyID(ctx context.Context, keyStorageConfig *kscPB.KeyStorageConfig) (uuid.UUID, error) {
	if !hasCryptoKeyID(keyStorageConfig) {
		return uuid.UUID{}, key.ErrKeyInvalidData.New(ctx, "crypto_key_id is required to unwrap DEK")
	}
	cryptoKeyID := keyStorageConfig.GetCryptoKeyIdUUID()
	if !cryptoKeyID.Valid {
		return uuid.UUID{}, key.ErrKeyInvalidData.New(ctx, "crypto_key_id must be >= 0")
	}
	return cryptoKeyID.UUID, nil
}
