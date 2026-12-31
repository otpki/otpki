package user

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store interface {
	// @auth:resource=RESOURCE_USER,action=ACTION_CREATE
	CreateUser(ctx context.Context, user *authPB.User) (uuid.UUID, error)

	// @auth:resource=RESOURCE_USER,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetUser(ctx context.Context, id uuid.UUID) (*authPB.User, error)

	// @auth:resource=RESOURCE_USER,action=ACTION_READ
	// @cache:get key=username
	GetUserByUsername(ctx context.Context, username string) (*authPB.User, error)

	// @auth:resource=RESOURCE_USER,action=ACTION_READ
	// @cache:get key=sub,iss
	GetUserByOIDCSubjectAndIssuer(ctx context.Context, sub string, iss string) (*authPB.User, error)

	// @auth:resource=RESOURCE_USER,action=ACTION_UPDATE,object_id=user.GetIdUUID()
	UpdateUser(ctx context.Context, user *authPB.User, updateMask *fieldmaskpb.FieldMask) error

	// @auth:resource=RESOURCE_USER,action=ACTION_DELETE,object_id=id
	DeleteUser(ctx context.Context, id uuid.UUID) error

	// @auth:resource=RESOURCE_USER,action=ACTION_READ,list_id=id
	// @cache:skip
	GetUserList(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.User, *queryPB.PaginationResponse, error)

	// @cache:skip
	GetCurrentUser(ctx context.Context) (*authPB.User, error)

	// @auth:resource=RESOURCE_USER,action=ACTION_READ
	// @cache:skip
	CheckCurrentUserPermission(ctx context.Context, resource authPB.Resource, action authPB.Action) (bool, error)
}
