package local

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/otpki/otpki-pkg/cryptoenvelope"
	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki-pkg/oopsie"
	kscPB "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	pluginPB "github.com/otpki/otpki/gen/otpki/public/plugin/key_driver/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/internal/services/issuance/key"
	"github.com/otpki/otpki/internal/services/issuance/keystorageconfig"
	"github.com/otpki/otpki/pkg/sdk/plugin/keydriver"
	"github.com/rs/zerolog/log"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Service struct {
	db               database.Querier
	kscStore         keystorageconfig.Store
	keyDriverPlugins map[keydriver.ID]keydriver.Plugin
	activationStore  *keystorageconfig.ActivationStore
	envCryptoSvc     envcrypto.Service
}

func NewService(db database.Querier, kscStore keystorageconfig.Store, keyDriverPlugins map[keydriver.ID]keydriver.Plugin, activationStore *keystorageconfig.ActivationStore, envCryptoSvc envcrypto.Service) *Service {
	return &Service{db: db, kscStore: kscStore, keyDriverPlugins: keyDriverPlugins, activationStore: activationStore, envCryptoSvc: envCryptoSvc}
}

func (s *Service) InitializeAutoActivations(ctx context.Context) {
	request := &queryPB.PaginationRequest{
		PageSize:     100,
		WithoutCount: true,
		Filters: []*queryPB.Filter{{
			Column:   "auto_activation",
			Operator: queryPB.FilterOperator_FILTER_OPERATOR_EQUALS,
			Values: []*queryPB.FilterValue{{
				BoolValue: true,
			}},
		}},
	}

	for {
		configs, meta, err := s.kscStore.GetKeyStorageConfigList(ctx, request)
		if err != nil {
			log.Error().Err(oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "listing auto activation key storage configs"))
			break
		}

		for _, config := range configs {
			if !config.EnableActivation || !config.AutoActivation {
				continue
			}

			// we need to fetch the config again. this is inefficient but only occurs
			// at startup, so it's probably fine. this is because activation code is not exposed
			// over proto (for good reason)
			model, err := s.db.SelectKeyStorageConfig(ctx, config.GetIdUUID())
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) { // nothing to seed
					continue
				}
				log.Error().Err(oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "selecting key storage config %s", config.GetIdUUID()))
				continue
			}
			if err := envcrypto.DecryptFields(ctx, &model.KeyStorageConfig, s.envCryptoSvc, keystorageconfig.EncryptedKeyStorageConfigFields); err != nil {
				log.Error().Err(oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "decrypting key storage config %s", config.GetIdUUID()))
				continue
			}

			// while an empty string is a valid activation code, it is not a valid auto activation code
			if len(model.KeyStorageConfig.AutoActivationCode) == 0 {
				continue
			}

			if _, isActivated, err := s.activationStore.Get(ctx, config.GetIdUUID()); err == nil && isActivated {
				continue
			}

			// an explicit deactivation is a startup exception, not the rule.
			// the intent suppresses only this unattended seeding while an
			// explicit activate call still overrides it
			if hasIntent, err := s.activationStore.HasDeactivationIntent(ctx, config.GetIdUUID()); err != nil {
				log.Error().Err(oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "checking deactivation intent for key storage config %s", config.GetIdUUID()))
				continue
			} else if hasIntent {
				continue
			}

			if err := s.ActivateKeyStorageConfig(ctx, &kscPB.Activation{KeyStorageConfigId: config.Id, UseAutoActivation: true}); err != nil {
				log.Error().Err(oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "seeding activation state for key storage config %s", config.GetIdUUID()))
			}
		}

		if !meta.HasMore {
			break
		}

		if meta.NextPageToken != "" {
			request.PageToken = meta.NextPageToken
		} else {
			request.Skip += int64(len(configs))
		}
	}
}

func (s *Service) CreateKeyStorageConfig(ctx context.Context, keyStorageConfig *kscPB.KeyStorageConfig) (uuid.UUID, error) {
	if err := s.initializeCryptoConfig(ctx, keyStorageConfig); err != nil {
		return uuid.UUID{}, oopsie.In(keystorageconfig.ServiceName).Wrap(ctx, err)
	}

	model, err := keystorageconfig.ProtoToModel(keyStorageConfig)
	if err != nil {
		return uuid.UUID{}, keystorageconfig.ErrKeyStorageConfigInvalidData.Wrap(ctx, err)
	}
	if err = envcrypto.EncryptFields(ctx, model, s.envCryptoSvc, keystorageconfig.EncryptedKeyStorageConfigFields); err != nil {
		return uuid.UUID{}, oopsie.In(keystorageconfig.ServiceName).Wrap(ctx, err)
	}
	insertParam := sqlDB.KeyStorageConfigToInsertParams(model)
	insertParam.CryptoKeyID = keyStorageConfig.GetCryptoKeyIdUUID()
	id, err := s.db.InsertKeyStorageConfig(ctx, insertParam)
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.UUID{}, keystorageconfig.ErrKeyStorageConfigAlreadyExists.Wrap(ctx, err)
		}
		return uuid.UUID{}, oopsie.In(keystorageconfig.ServiceName).Wrap(ctx, err)
	}
	return id, nil
}

func (s *Service) SendKeyDriverMessage(ctx context.Context, message *pluginPB.KeyDriverMessage) (*anypb.Any, error) {
	keyStorageConfig := message.GetConfig()
	var activationCode string
	if keyStorageConfig == nil {
		configID := message.GetKeyStorageConfigIdUUID().UUID
		if configID == uuid.Nil {
			return nil, keystorageconfig.ErrKeyStorageConfigInvalidData.New(ctx, "key driver message requires key_storage_config_id or an inline config")
		}
		var err error
		keyStorageConfig, err = s.kscStore.GetKeyStorageConfig(ctx, configID)
		if err != nil {
			return nil, oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "getting key storage config %s for key driver message", message.GetKeyStorageConfigId())
		}
		activationCode, _, _ = s.activationStore.Get(ctx, keyStorageConfig.GetIdUUID())
	}
	plugin, err := s.getKeyDriverPlugin(ctx, keyStorageConfig.KeyDriverType)
	if err != nil {
		return nil, err
	}
	handler, ok := plugin.(keydriver.MessageHandler)
	if !ok {
		return nil, keystorageconfig.ErrKeyStorageConfigInvalidData.Errorf(ctx, "key driver %s does not support messages", keyStorageConfig.KeyDriverType)
	}
	resp, err := handler.SendKeyDriverMessage(ctx, message.Message, keyStorageConfig, activationCode)
	if err != nil {
		s.ReconcileActivationLoss(ctx, keyStorageConfig, err)
		return nil, oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "sending key driver message for key storage config %s", keyStorageConfig.GetIdUUID())
	}
	return resp, nil
}

func (s *Service) ReconcileActivationLoss(ctx context.Context, keyStorageConfig *kscPB.KeyStorageConfig, opErr error) {
	if opErr == nil || keyStorageConfig == nil || !keyStorageConfig.EnableActivation || !errors.Is(opErr, keydriver.ErrActivationLost) {
		return
	}
	configID := keyStorageConfig.GetIdUUID()
	if configID == uuid.Nil {
		return
	}
	// resolve the driver hook from the config the caller already holds so a
	// key operation without key storage config read rights still tears down
	var handler keydriver.DeactivationHandler
	if plugin, err := s.getKeyDriverPlugin(ctx, keyStorageConfig.KeyDriverType); err == nil {
		if h, ok := plugin.(keydriver.DeactivationHandler); ok {
			handler = h
		}
	}
	if err := s.activationStore.Deactivate(ctx, configID); err != nil {
		log.Ctx(ctx).Warn().Err(err).Msgf("dropping activation for key storage config %s after the key driver reported its credential no longer authenticates", configID)
	}
	if handler != nil {
		if err := handler.DeactivateKeyStorageConfig(ctx, keyStorageConfig); err != nil {
			log.Ctx(ctx).Warn().Err(err).Msgf("key driver deactivation for key storage config %s after reported activation loss", configID)
		}
	}
	if !keyStorageConfig.AutoActivation {
		return
	}
	if err := s.ActivateKeyStorageConfig(ctx, &kscPB.Activation{KeyStorageConfigId: keyStorageConfig.Id, UseAutoActivation: true}); err != nil {
		if oopsie.ConnectCodeOf(err) == connect.CodeFailedPrecondition || errors.Is(err, keydriver.ErrActivationLost) {
			// no stored code, or the stored code is rejected too, keep the
			// deactivation intent so startup seeding does not retry a dead
			// credential
			return
		}
		// the backend was unreachable rather than the credential rejected
		// clear the intent so the next startup seeding can retry activation
		if cerr := s.activationStore.ClearDeactivationIntent(ctx, configID); cerr != nil {
			log.Ctx(ctx).Warn().Err(cerr).Msgf("clearing deactivation intent for key storage config %s after failed reactivation", configID)
		}
		log.Ctx(ctx).Warn().Err(err).Msgf("reactivation of key storage config %s after reported activation loss failed", configID)
	}
}

func (s *Service) ActivateKeyStorageConfig(ctx context.Context, activation *kscPB.Activation) error {
	// need to get directly from DB to fetch activation code
	cfg, err := s.db.SelectKeyStorageConfig(ctx, activation.GetKeyStorageConfigIdUUID())
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return keystorageconfig.ErrKeyStorageConfigNotFound.Wrapf(ctx, err, "selecting key storage config %s", activation.GetKeyStorageConfigIdUUID())
		}
		return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "selecting key storage config %s", activation.GetKeyStorageConfigIdUUID())
	}
	if err := envcrypto.DecryptFields(ctx, &cfg.KeyStorageConfig, s.envCryptoSvc, keystorageconfig.EncryptedKeyStorageConfigFields); err != nil {
		return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "decrypting key storage config %s", activation.GetKeyStorageConfigIdUUID())
	}

	// if activation is disabled, the config is always active and no activation code is necessary
	if !cfg.KeyStorageConfig.EnableActivation {
		_ = s.activationStore.Delete(ctx, activation.GetKeyStorageConfigIdUUID())
		return nil
	}

	// if we are forcing auto activation, use the auto activation code
	if activation.UseAutoActivation {
		if !cfg.KeyStorageConfig.AutoActivation || len(cfg.KeyStorageConfig.AutoActivationCode) == 0 {
			return keystorageconfig.ErrKeyStorageConfigAutoActivationUninitialized.Errorf(ctx, "no stored activation code for key storage config %s", activation.GetKeyStorageConfigIdUUID())
		}
		activation.ActivationCode = string(cfg.KeyStorageConfig.AutoActivationCode)
		activation.SecretShares = []string{}
	}

	// decode the shamir secrets
	if activation.ActivationCode == "" && len(activation.SecretShares) != 0 {
		secret, err := helpers.ShamirHexStringsToSecret(ctx, activation.SecretShares)
		if err != nil {
			return keystorageconfig.ErrSecretInvalid.Wrap(ctx, err)
		}
		activation.ActivationCode = secret
		activation.SecretShares = []string{}
	}

	plugin, err := s.getKeyDriverPlugin(ctx, cfg.KeyStorageConfig.KeyDriverType)
	if err != nil {
		return err
	}
	cfgProto, err := keystorageconfig.ModelToProto(&cfg.KeyStorageConfig, cfg.CryptoKeyID)
	if err != nil {
		return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "converting key storage config %s for activation validation", activation.GetKeyStorageConfigIdUUID())
	}
	if validator, ok := plugin.(keydriver.ActivationValidator); ok {
		if err := validator.ValidateActivation(ctx, cfgProto, activation.ActivationCode); err != nil {
			return err
		}
	}

	// if this is a long-lived activation and auto activation is enabled, update the activation code
	if cfg.KeyStorageConfig.AutoActivation && !activation.UseAutoActivation && activation.ActivationDuration.AsDuration() == 0 {
		autoActivationCode, err := envcrypto.EncryptBytes(ctx, []byte(activation.ActivationCode), s.envCryptoSvc, "key storage auto activation code")
		if err != nil {
			return err
		}
		// need to use DB as PB does not expose activation code
		cfg.KeyStorageConfig.AutoActivationCode = autoActivationCode
		_, err = s.db.UpdateKeyStorageConfig(ctx, sqlDB.KeyStorageConfigToUpdateParams(&cfg.KeyStorageConfig, &fieldmaskpb.FieldMask{Paths: []string{"auto_activation_code"}}))
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return keystorageconfig.ErrKeyStorageConfigNotFound.Wrapf(ctx, err, "updating auto activation code for key storage config %s", activation.GetKeyStorageConfigIdUUID())
			}
			return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "updating auto activation code for key storage config %s", activation.GetKeyStorageConfigIdUUID())
		}
	}

	if err := s.activationStore.Put(ctx, activation.GetKeyStorageConfigIdUUID(), activation.ActivationCode, activation.ActivationDuration.AsDuration()); err != nil {
		return err
	}

	// any successful activation — by pin or by stored code — is an explicit
	// act that overrides a previously recorded deactivation intent
	return s.activationStore.ClearDeactivationIntent(ctx, activation.GetKeyStorageConfigIdUUID())
}

func (s *Service) DeactivateKeyStorageConfig(ctx context.Context, keyStorageConfigID uuid.UUID) error {
	// Resolve the deactivation hook before dropping activation state so it can
	// read the config. Deactivation itself must never be gated on config or
	// plugin resolution
	var handler keydriver.DeactivationHandler
	var handlerConfig *kscPB.KeyStorageConfig
	if cfg, err := s.kscStore.GetKeyStorageConfig(ctx, keyStorageConfigID); err == nil && cfg != nil {
		if plugin, err := s.getKeyDriverPlugin(ctx, cfg.KeyDriverType); err == nil {
			if h, ok := plugin.(keydriver.DeactivationHandler); ok {
				handler, handlerConfig = h, cfg
			}
		}
	}
	if err := s.activationStore.Deactivate(ctx, keyStorageConfigID); err != nil {
		return err
	}
	if handler != nil {
		if err := handler.DeactivateKeyStorageConfig(ctx, handlerConfig); err != nil {
			return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "key driver deactivation for key storage config %s", keyStorageConfigID)
		}
	}
	return nil
}

func (s *Service) initializeCryptoConfig(ctx context.Context, cfg *kscPB.KeyStorageConfig) error {
	if cfg == nil {
		return keystorageconfig.ErrKeyStorageConfigInvalidData.New(ctx, "key storage config is required")
	}
	if cfg.CryptoKeyId == nil {
		return nil
	}
	cryptoKeyID := cfg.GetCryptoKeyIdUUID()
	if !cryptoKeyID.Valid {
		return s.initializePasswordCryptoConfig(ctx, cfg)
	}

	cryptoKey, err := s.db.SelectKey(ctx, cryptoKeyID.UUID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return key.ErrKeyNotFound.Wrapf(ctx, err, "selecting crypto key %s", cryptoKeyID.UUID)
		}
		return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "selecting crypto key %s", cryptoKeyID.UUID)
	}

	pub, err := helpers.UnmarshalPublicKey(cryptoKey.PublicKeyData)
	if err != nil {
		return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "unmarshaling crypto key %s public key", cryptoKeyID.UUID)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return keystorageconfig.ErrKeyStorageConfigInvalidData.Errorf(ctx, "unsupported crypto key type %T: only RSA is supported for DEK wrapping", pub)
	}
	const minRSAWrapBits = 2048
	rsaBits := 0
	if rsaPub.N != nil {
		rsaBits = rsaPub.N.BitLen()
	}
	if rsaBits < minRSAWrapBits {
		return keystorageconfig.ErrKeyStorageConfigInvalidData.Errorf(
			ctx,
			"crypto key %s RSA modulus is too small for DEK wrapping: got %d bits, require at least %d bits",
			cryptoKeyID.UUID,
			rsaBits,
			minRSAWrapBits,
		)
	}

	dek := make([]byte, 32) // AES-256
	if _, err := rand.Read(dek); err != nil {
		return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "generating DEK")
	}

	wrappedDEK, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, rsaPub, dek, nil)
	if err != nil {
		return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "wrapping DEK with crypto key %s", cryptoKeyID.UUID)
	}

	cfg.ConfigData, err = anypb.New(&pluginPB.KeyStorageCryptoConfig{
		WrappedDek: wrappedDEK,
	})
	if err != nil {
		return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "marshaling key storage crypto config")
	}
	return nil
}

func (s *Service) initializePasswordCryptoConfig(ctx context.Context, cfg *kscPB.KeyStorageConfig) error {
	secret, err := cryptoenvelope.PasswordWrapSecretFromEnv()
	if err != nil {
		return oopsie.In(keystorageconfig.ServiceName).Wrap(ctx, err)
	}
	dek := make([]byte, 32) // AES-256
	if _, err = rand.Read(dek); err != nil {
		return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "generating DEK")
	}
	wrappedDEK, err := cryptoenvelope.WrapDEKWithPassword(secret, dek)
	if err != nil {
		return oopsie.In(keystorageconfig.ServiceName).Wrap(ctx, err)
	}

	cfg.ConfigData, err = anypb.New(&pluginPB.KeyStorageCryptoConfig{
		WrappedDek: wrappedDEK,
	})
	if err != nil {
		return oopsie.In(keystorageconfig.ServiceName).Wrapf(ctx, err, "marshaling key storage crypto config")
	}
	return nil
}

func (s *Service) getKeyDriverPlugin(ctx context.Context, driverType string) (keydriver.Plugin, error) {
	driverID, err := keydriver.ParseID(driverType)
	if err != nil {
		return nil, keystorageconfig.ErrKeyStorageConfigInvalidData.Wrapf(ctx, err, "invalid key driver %q", driverType)
	}
	plugin, ok := s.keyDriverPlugins[driverID]
	if !ok || plugin == nil {
		return nil, keystorageconfig.ErrKeyStorageConfigInvalidData.Errorf(ctx, "unsupported key driver %s", driverID)
	}
	return plugin, nil
}
