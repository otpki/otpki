package keystorageconfig

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	kscPB "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	pluginPB "github.com/otpki/otpki/gen/otpki/public/plugin/key_driver/v1"
	"github.com/otpki/otpki/internal/database"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Service interface {
	// @auth:resource=RESOURCE_KEY_STORAGE_CONFIG,action=ACTION_CREATE
	CreateKeyStorageConfig(ctx context.Context, req *kscPB.KeyStorageConfig) (uuid.UUID, error)

	// @auth:resource=RESOURCE_KEY_STORAGE_CONFIG,action=ACTION_READ,object_id=message.GetKeyStorageConfigIdUUID().UUID
	SendKeyDriverMessage(ctx context.Context, message *pluginPB.KeyDriverMessage) (*anypb.Any, error)

	// @auth:resource=RESOURCE_KEY_STORAGE_CONFIG,action=ACTION_UPDATE,object_id=activation.GetKeyStorageConfigIdUUID()
	ActivateKeyStorageConfig(ctx context.Context, activation *kscPB.Activation) error

	// @auth:resource=RESOURCE_KEY_STORAGE_CONFIG,action=ACTION_UPDATE,object_id=keyStorageConfigID
	DeactivateKeyStorageConfig(ctx context.Context, keyStorageConfigID uuid.UUID) error
}

type Store interface {
	// @auth:resource=RESOURCE_KEY_STORAGE_CONFIG,action=ACTION_CREATE
	ImportKeyStorageConfigs(ctx context.Context, page []*kscPB.KeyStorageConfig, dryRun bool) (int64, error)
	// @auth:resource=RESOURCE_KEY_STORAGE_CONFIG,action=ACTION_READ,list_id=id
	// @cache:skip
	ExportKeyStorageConfigs(ctx context.Context, query *queryPB.PaginationRequest) ([]*kscPB.KeyStorageConfig, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_KEY_STORAGE_CONFIG,action=ACTION_READ,object_id=id
	// @cache:skip
	GetKeyStorageConfig(ctx context.Context, id uuid.UUID) (*kscPB.KeyStorageConfig, error)

	// @auth:resource=RESOURCE_KEY_STORAGE_CONFIG,action=ACTION_UPDATE,object_id=config.GetIdUUID()
	UpdateKeyStorageConfig(ctx context.Context, config *kscPB.KeyStorageConfig, updateMask *fieldmaskpb.FieldMask) error

	// @auth:resource=RESOURCE_KEY_STORAGE_CONFIG,action=ACTION_DELETE,object_id=id
	DeleteKeyStorageConfig(ctx context.Context, id uuid.UUID) error

	// @auth:resource=RESOURCE_KEY_STORAGE_CONFIG,action=ACTION_READ,list_id=id
	// @cache:skip
	GetKeyStorageConfigList(ctx context.Context, query *queryPB.PaginationRequest) ([]*kscPB.KeyStorageConfig, *queryPB.PaginationResponse, error)
}

type LockingStore interface {
	GetKeyStorageConfigForUpdate(ctx context.Context, q database.Querier, id uuid.UUID) (*kscPB.KeyStorageConfig, error)
	UpdateKeyStorageConfigLocked(ctx context.Context, q database.Querier, config *kscPB.KeyStorageConfig, updateMask *fieldmaskpb.FieldMask) error
}
