package group

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store interface {
	// @auth:resource=RESOURCE_GROUP,action=ACTION_CREATE
	CreateGroup(ctx context.Context, group *authPB.Group) (uuid.UUID, error)

	// @auth:resource=RESOURCE_GROUP,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetGroup(ctx context.Context, id uuid.UUID) (*authPB.Group, error)

	// @auth:resource=RESOURCE_GROUP,action=ACTION_READ
	// @cache:get key=ids
	GetManyGroups(ctx context.Context, ids []uuid.UUID) ([]*authPB.Group, error)

	// @auth:resource=RESOURCE_GROUP,action=ACTION_UPDATE,object_id=group.GetIdUUID()
	UpdateGroup(ctx context.Context, group *authPB.Group, updateMask *fieldmaskpb.FieldMask) error

	// @auth:resource=RESOURCE_GROUP,action=ACTION_DELETE,object_id=id
	DeleteGroup(ctx context.Context, id uuid.UUID) error

	// @auth:resource=RESOURCE_GROUP,action=ACTION_READ,list_id=id
	// @cache:skip
	GetGroupList(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.Group, *queryPB.PaginationResponse, error)
}
