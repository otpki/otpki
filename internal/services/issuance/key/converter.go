package key

import (
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func ModelToProto(keyModel *sqlDB.Key) (*keyPB.Key, error) {
	// attempt to unmarshal. if unmarshaling fails, it means it's probably encrypted
	// in which case we shouldn't return it. if it's malformed, that's fine too,
	// that just means only the plugin that created it can read it
	// on error unmarshaling, we return an empty (yet initialized) anypb
	var keyConfigData anypb.Any
	_ = proto.Unmarshal(keyModel.KeyConfigData, &keyConfigData)

	return &keyPB.Key{
		Id:                 keyModel.ID.String(),
		Name:               keyModel.Name,
		Description:        keyModel.Description,
		KeyType:            keyPB.KeyType(keyModel.KeyType),
		KeyConfigData:      &keyConfigData,
		KeyStorageConfigId: keyModel.KeyStorageConfigID.String(),
		KeyDriverType:      keyModel.KeyDriverType,
		PublicKeyPem:       string(keyModel.PublicKeyData),
		PublicKeyHash:      keyModel.PublicKeyHash,
		CreatedAt:          timestamppb.New(keyModel.CreatedAt.Time),
		UpdatedAt:          timestamppb.New(keyModel.UpdatedAt.Time),
	}, nil
}

func ProtoToModel(keyProto *keyPB.Key) (*sqlDB.Key, error) {
	anyPBBytes, err := proto.Marshal(keyProto.KeyConfigData)
	if err != nil {
		return nil, err
	}

	return &sqlDB.Key{
		ID:                 keyProto.GetIdUUID(),
		Name:               keyProto.Name,
		Description:        keyProto.Description,
		KeyType:            int32(keyProto.KeyType),
		KeyDriverType:      keyProto.KeyDriverType,
		KeyConfigData:      anyPBBytes,
		KeyStorageConfigID: keyProto.GetKeyStorageConfigIdUUID(),
		PublicKeyData:      []byte(keyProto.PublicKeyPem),
		PublicKeyHash:      keyProto.PublicKeyHash,
	}, nil
}

func DataToProto(keyData DataProvider) *keyPB.Key {
	return &keyPB.Key{
		Id:                 keyData.ID().String(),
		Name:               keyData.Name(),
		Description:        keyData.Description(),
		KeyType:            keyData.KeyType(),
		KeyConfigData:      keyData.KeyConfigData(),
		KeyStorageConfigId: keyData.KeyStorageConfigID().String(),
		KeyDriverType:      keyData.KeyDriverType(),
		PublicKeyPem:       keyData.PublicKeyPEM(),
	}
}
