package role

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store interface {
	// @auth:resource=RESOURCE_ROLE,action=ACTION_CREATE
	ImportRoles(ctx context.Context, page []*authPB.Role, dryRun bool) (int64, error)
	// @auth:resource=RESOURCE_ROLE,action=ACTION_CREATE
	ImportPermissions(ctx context.Context, page []*authPB.Permission, dryRun bool) (int64, error)

	// @auth:resource=RESOURCE_ROLE,action=ACTION_READ,list_id=id
	// @cache:skip
	ExportRoles(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.Role, *queryPB.PaginationResponse, error)
	// @auth:resource=RESOURCE_ROLE,action=ACTION_READ,list_id=id
	// @cache:skip
	ExportPermissions(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.Permission, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_ROLE,action=ACTION_CREATE
	CreateRole(ctx context.Context, role *authPB.Role) (uuid.UUID, error)

	BootstrapRole(ctx context.Context, role *authPB.Role) (uuid.UUID, error)

	// BootstrapRolePermissions replaces a role's permission set. Like
	// BootstrapRole it is intentionally not authorization-gated and bypasses
	// system-role immutability. it exists for startup bootstrap of managed
	// roles (super-admin, service principals).
	BootstrapRolePermissions(ctx context.Context, roleID uuid.UUID, permissions []*authPB.Permission) error

	// @auth:resource=RESOURCE_ROLE,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetRole(ctx context.Context, id uuid.UUID) (*authPB.Role, error)

	// @auth:resource=RESOURCE_ROLE,action=ACTION_READ
	// @cache:get key=ids
	GetManyRoles(ctx context.Context, ids []uuid.UUID) ([]*authPB.Role, error)

	// @auth:resource=RESOURCE_ROLE,action=ACTION_READ
	// @cache:get key=names
	GetManyRolesByNames(ctx context.Context, names []string) ([]*authPB.Role, error)

	// @auth:resource=RESOURCE_ROLE,action=ACTION_CREATE
	CreateOrGetManyRolesByNames(ctx context.Context, names []string) ([]*authPB.Role, error)

	// CreateOrGetManyOIDCRolesByNames is the OIDC login flow's variant of
	// CreateOrGetManyRolesByNames. missing roles are created tagged
	// source=oidc. A pre-existing role with the same name is returned as-is and
	// is never re-tagged, so roles created manually before enrollment stay
	// fully mutable. called on every OIDC login and almost always a no-op -
	// skipping cache interaction keeps the hot path from flushing the role
	// cache, and an actually-created role is visible locally within the TTL.
	// @auth:resource=RESOURCE_ROLE,action=ACTION_CREATE
	// @cache:skip
	CreateOrGetManyOIDCRolesByNames(ctx context.Context, names []string) ([]*authPB.Role, error)

	// @auth:resource=RESOURCE_ROLE,action=ACTION_UPDATE,object_id=role.GetIdUUID()
	UpdateRole(ctx context.Context, role *authPB.Role, updateMask *fieldmaskpb.FieldMask) error

	// @auth:resource=RESOURCE_ROLE,action=ACTION_DELETE,object_id=id
	DeleteRole(ctx context.Context, id uuid.UUID) error

	// @auth:resource=RESOURCE_ROLE,action=ACTION_READ,list_id=id
	// @cache:skip
	GetRoleList(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.Role, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_ROLE,action=ACTION_UPDATE,object_id=roleID
	SetRolePermissions(ctx context.Context, permissions []*authPB.Permission, roleID uuid.UUID) error

	// @auth:resource=RESOURCE_ROLE,action=ACTION_READ,object_id=roleID
	// @cache:get key=roleID
	GetRolePermissions(ctx context.Context, roleID uuid.UUID) ([]*authPB.Permission, error)
}
