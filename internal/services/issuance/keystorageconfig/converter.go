package keystorageconfig

import (
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/password"
	kscPB "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

func ModelToProto(keyStorageConfigModel *sqlDB.KeyStorageConfig, cryptoKeyID uuid.NullUUID) (*kscPB.KeyStorageConfig, error) {
	var configData anypb.Any
	err := proto.Unmarshal(keyStorageConfigModel.ConfigData, &configData)
	if err != nil {
		return nil, err
	}
	var pluginData anypb.Any
	err = proto.Unmarshal(keyStorageConfigModel.PluginData, &pluginData)
	if err != nil {
		return nil, err
	}
	native := &kscPB.KeyStorageConfigNative{
		Id:                     keyStorageConfigModel.ID,
		Name:                   keyStorageConfigModel.Name,
		Description:            keyStorageConfigModel.Description,
		KeyDriverType:          keyStorageConfigModel.KeyDriverType,
		ConfigData:             &configData,
		PluginData:             &pluginData,
		CryptoKeyId:            cryptoKeyID,
		EnableActivation:       keyStorageConfigModel.EnableActivation,
		AutoActivation:         keyStorageConfigModel.AutoActivation,
		VerifyActivation:       keyStorageConfigModel.VerifyActivation,
		ActivationCodeToVerify: keyStorageConfigModel.ActivationCodeToVerify,
		CreatedAt:              keyStorageConfigModel.CreatedAt.Time,
		UpdatedAt:              keyStorageConfigModel.UpdatedAt.Time,
	}
	return native.ToProto()
}

// NOTE: caller must specify encrypted auto activation code on return struct before storing
// they must also set crypto key ID
func ProtoToModel(protoConfig *kscPB.KeyStorageConfig) (*sqlDB.KeyStorageConfig, error) {
	native, err := protoConfig.ToNative()
	if err != nil {
		return nil, err
	}
	configData, err := proto.Marshal(native.ConfigData)
	if err != nil {
		return nil, err
	}
	pluginData, err := proto.Marshal(native.PluginData)
	if err != nil {
		return nil, err
	}

	// Get/export responses carry the stored hash. Preserve it so cloned or
	// imported configs keep the same code; only hash newly supplied values.
	hashedVerifyCode := native.ActivationCodeToVerify
	if !strings.HasPrefix(hashedVerifyCode, "$argon2id$") {
		hashedVerifyCode, err = password.HashPassword(native.ActivationCodeToVerify)
		if err != nil {
			return nil, err
		}
	}

	model := &sqlDB.KeyStorageConfig{
		ID:                     native.Id,
		Name:                   native.Name,
		Description:            native.Description,
		KeyDriverType:          native.KeyDriverType,
		ConfigData:             configData,
		PluginData:             pluginData,
		EnableActivation:       native.EnableActivation,
		AutoActivation:         native.AutoActivation,
		AutoActivationCode:     []byte{},
		VerifyActivation:       native.VerifyActivation,
		ActivationCodeToVerify: hashedVerifyCode,
	}

	return model, nil
}

func ModelToProtoWithAdditionalData(model *sqlDB.KeyStorageConfig, additionalData map[string]any) (*kscPB.KeyStorageConfig, error) {
	cryptoKeyID, ok := additionalData["crypto_key_id"].(uuid.NullUUID)
	if !ok {
		return nil, fmt.Errorf("crypto_key_id must be uuid.NullUUID")
	}
	return ModelToProto(model, cryptoKeyID)
}
