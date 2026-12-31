package extendedkeyusage

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	extPB "github.com/otpki/otpki/gen/otpki/common/core/extended_key_usage/v1"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store interface {
	// @auth:resource=RESOURCE_EXTENDED_KEY_USAGE,action=ACTION_CREATE
	ImportCustomExtendedKeyUsages(ctx context.Context, page []*extPB.CustomExtKeyUsage, dryRun bool) (int64, error)

	// @auth:resource=RESOURCE_EXTENDED_KEY_USAGE,action=ACTION_READ,list_id=id
	// @cache:skip
	ExportCustomExtendedKeyUsages(ctx context.Context, query *queryPB.PaginationRequest) ([]*extPB.CustomExtKeyUsage, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_EXTENDED_KEY_USAGE,action=ACTION_CREATE
	CreateCustomExtendedKeyUsage(ctx context.Context, ekuMsg *extPB.CustomExtKeyUsage) (uuid.UUID, error)

	// @auth:resource=RESOURCE_EXTENDED_KEY_USAGE,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetCustomExtendedKeyUsage(ctx context.Context, id uuid.UUID) (*extPB.CustomExtKeyUsage, error)

	// @auth:resource=RESOURCE_EXTENDED_KEY_USAGE,action=ACTION_READ,list_id=id
	// @cache:skip
	GetCustomExtendedKeyUsageList(ctx context.Context, query *queryPB.PaginationRequest) ([]*extPB.CustomExtKeyUsage, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_EXTENDED_KEY_USAGE,action=ACTION_UPDATE,object_id=data.GetIdUUID()
	UpdateCustomExtendedKeyUsage(ctx context.Context, data *extPB.CustomExtKeyUsage, updateMask *fieldmaskpb.FieldMask) error

	// @auth:resource=RESOURCE_EXTENDED_KEY_USAGE,action=ACTION_DELETE,object_id=id
	DeleteCustomExtendedKeyUsage(ctx context.Context, id uuid.UUID) error

	// @auth:resource=RESOURCE_EXTENDED_KEY_USAGE,action=ACTION_READ
	// @cache:get key=ids
	GetCustomExtendedKeyUsages(ctx context.Context, ids []uuid.UUID) ([]*extPB.CustomExtKeyUsage, error)
}
