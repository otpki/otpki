package local

import (
	"context"
	"errors"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/auth/permissioncatalog"
	"github.com/otpki/otpki/internal/services/auth/role"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store struct {
	db          database.Querier
	permissions *permissioncatalog.Catalog
}

func NewStore(db database.Querier, permissions *permissioncatalog.Catalog) *Store {
	return &Store{db: db, permissions: permissions}
}

func (s *Store) CreateRole(ctx context.Context, roleProto *authPB.Role) (uuid.UUID, error) {
	// system_role and source are managed internally (bootstrap paths, OIDC
	// login flow). manually created roles are always plain mutable roles
	if roleProto.SystemRole || roleProto.Source != authPB.RoleSource_ROLE_SOURCE_UNSPECIFIED {
		return uuid.UUID{}, role.ErrRoleManaged.New(ctx, "role has internally managed fields")
	}
	model, err := role.ProtoToModel(roleProto)
	if err != nil {
		return uuid.UUID{}, role.ErrRoleInvalidData.Wrap(ctx, err)
	}
	id, err := s.db.InsertRole(ctx, sqlDB.RoleToInsertParams(model))
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.UUID{}, role.ErrRoleAlreadyExists.Wrap(ctx, err)
		}
		return uuid.UUID{}, oopsie.In(role.ServiceName).Wrap(ctx, err)
	}
	return id, nil
}

func (s *Store) BootstrapRole(ctx context.Context, roleProto *authPB.Role) (uuid.UUID, error) {
	model, err := role.ProtoToModel(roleProto)
	if err != nil {
		return uuid.UUID{}, role.ErrRoleInvalidData.Wrap(ctx, err)
	}
	params := sqlDB.BootstrapRolesParams{
		ID:          model.ID,
		Name:        model.Name,
		Description: model.Description,
		SystemRole:  model.SystemRole,
		Source:      model.Source,
	}
	id, err := s.db.BootstrapRoles(ctx, params)
	if err == nil {
		return id, nil
	}
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "23505" {
		return uuid.UUID{}, oopsie.In(role.ServiceName).Wrap(ctx, err)
	}
	// a pre-existing role with a different id holds this name (e.g. created
	// manually before the role became reserved): claim it so the roles table
	// reflects the managed role. The existing row id is kept, so the returned
	// id may differ from the requested one.
	id, err = s.db.ClaimBootstrapRoleByName(ctx, sqlDB.ClaimBootstrapRoleByNameParams{
		Name:        model.Name,
		Description: model.Description,
		Source:      model.Source,
	})
	if err != nil {
		return uuid.UUID{}, oopsie.In(role.ServiceName).Wrapf(ctx, err, "claiming role %s", model.Name)
	}
	return id, nil
}

func (s *Store) GetRole(ctx context.Context, id uuid.UUID) (*authPB.Role, error) {
	model, err := s.db.SelectRole(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, role.ErrRoleNotFound.Wrapf(ctx, err, "selecting role %s", id)
		}
		return nil, oopsie.In(role.ServiceName).Wrapf(ctx, err, "selecting role %s", id)
	}
	return role.ModelToProto(&model)
}

func (s *Store) GetManyRoles(ctx context.Context, ids []uuid.UUID) ([]*authPB.Role, error) {
	models, err := s.db.SelectManyRoles(ctx, ids)
	if err != nil {
		return nil, oopsie.In(role.ServiceName).Wrap(ctx, err)
	}
	roles := make([]*authPB.Role, len(models))
	for i, model := range models {
		roles[i], err = role.ModelToProto(&model)
		if err != nil {
			return nil, err
		}
	}
	return roles, nil
}

func (s *Store) GetManyRolesByNames(ctx context.Context, names []string) ([]*authPB.Role, error) {
	models, err := s.db.SelectManyRolesByNames(ctx, names)
	if err != nil {
		return nil, oopsie.In(role.ServiceName).Wrap(ctx, err)
	}
	roles := make([]*authPB.Role, len(models))
	for i, model := range models {
		roles[i], err = role.ModelToProto(&model)
		if err != nil {
			return nil, err
		}
	}
	return roles, nil
}

func (s *Store) CreateOrGetManyRolesByNames(ctx context.Context, names []string) ([]*authPB.Role, error) {
	return s.createOrGetManyRolesByNames(ctx, names, authPB.RoleSource_ROLE_SOURCE_UNSPECIFIED)
}

func (s *Store) CreateOrGetManyOIDCRolesByNames(ctx context.Context, names []string) ([]*authPB.Role, error) {
	return s.createOrGetManyRolesByNames(ctx, names, authPB.RoleSource_ROLE_SOURCE_OIDC)
}

func (s *Store) createOrGetManyRolesByNames(ctx context.Context, names []string, source authPB.RoleSource) ([]*authPB.Role, error) {
	descriptions := make([]string, len(names))
	sources := make([]int32, len(names))
	for i := range names {
		descriptions[i] = "Automatically generated role."
		sources[i] = int32(source)
	}

	models, err := s.db.InsertManyRolesByNames(ctx, sqlDB.InsertManyRolesByNamesParams{
		Names:        names,
		Descriptions: descriptions,
		Sources:      sources,
	})
	if err != nil {
		return nil, oopsie.In(role.ServiceName).Wrap(ctx, err)
	}
	roles := make([]*authPB.Role, len(models))
	for i, model := range models {
		roleModel := sqlDB.Role{
			ID:          model.ID,
			CreatedAt:   model.CreatedAt,
			UpdatedAt:   model.UpdatedAt,
			Name:        model.Name,
			Description: model.Description,
			SystemRole:  model.SystemRole,
			Source:      model.Source,
		}
		roles[i], err = role.ModelToProto(&roleModel)
		if err != nil {
			return nil, err
		}
	}
	return roles, nil
}

// updateableRoleFields are the only field-mask paths UpdateRole honors. managed
// fields (system_role, source) are rejected outright rather than silently
// dropped.
var updateableRoleFields = map[string]bool{"name": true, "description": true}

func (s *Store) UpdateRole(ctx context.Context, roleProto *authPB.Role, updateMask *fieldmaskpb.FieldMask) error {
	existing, err := s.db.SelectRole(ctx, roleProto.GetIdUUID())
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return role.ErrRoleNotFound.Wrapf(ctx, err, "selecting role %s", roleProto.GetIdUUID())
		}
		return oopsie.In(role.ServiceName).Wrapf(ctx, err, "selecting role %s", roleProto.GetIdUUID())
	}
	if existing.SystemRole {
		return role.ErrRoleImmutable.New(ctx, "system roles are immutable")
	}
	for _, path := range updateMask.GetPaths() {
		if !updateableRoleFields[path] {
			return role.ErrRoleManaged.Wrapf(ctx, nil, "role field %q is managed internally", path)
		}
		// the name is the join key for OIDC-provisioned roles. renaming would
		// detach the role from the claim mapping
		if path == "name" && existing.Source == int32(authPB.RoleSource_ROLE_SOURCE_OIDC) {
			return role.ErrRoleManaged.Wrapf(ctx, nil, "OIDC roles cannot be renamed")
		}
	}

	model, err := role.ProtoToModel(roleProto)
	if err != nil {
		return role.ErrRoleInvalidData.Wrap(ctx, err)
	}

	// update in database
	_, err = s.db.UpdateRole(ctx, sqlDB.RoleToUpdateParams(model, updateMask))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return role.ErrRoleNotFound.Wrapf(ctx, err, "updating role %s", roleProto.GetIdUUID())
		}
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return role.ErrRoleAlreadyExists.Wrap(ctx, err)
		}
		return oopsie.In(role.ServiceName).Wrapf(ctx, err, "updating role %s", roleProto.GetIdUUID())
	}
	return nil
}

func (s *Store) DeleteRole(ctx context.Context, id uuid.UUID) error {
	existing, err := s.db.SelectRole(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return role.ErrRoleNotFound.Wrapf(ctx, err, "selecting role %s", id)
		}
		return oopsie.In(role.ServiceName).Wrapf(ctx, err, "selecting role %s", id)
	}
	if existing.SystemRole {
		return role.ErrRoleImmutable.New(ctx, "system roles are immutable")
	}
	// OIDC roles may be deleted manually. the OIDC login flow recreates them on
	// next use
	if err := s.db.DeleteRole(ctx, id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return role.ErrRoleNotFound.Wrapf(ctx, err, "deleting role %s", id)
		}
		return oopsie.In(role.ServiceName).Wrapf(ctx, err, "deleting role %s", id)
	}
	return nil
}

func (s *Store) GetRoleList(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.Role, *queryPB.PaginationResponse, error) {
	data, meta, err := paginate.ProtoPaginate(
		ctx,
		s.db.Conn(),
		nil,
		"roles",
		query,
		role.ModelToProto,
	)
	if err != nil {
		return nil, nil, oopsie.In(role.ServiceName).Wrap(ctx, err)
	}
	return data, meta, nil
}

func (s *Store) SetRolePermissions(ctx context.Context, permissions []*authPB.Permission, roleID uuid.UUID) error {
	if roleID == uuid.Nil {
		return role.ErrRoleInvalidData.Wrapf(ctx, nil, "role ID must be specified")
	}
	existing, err := s.db.SelectRole(ctx, roleID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return role.ErrRoleNotFound.Wrapf(ctx, err, "selecting role %s", roleID)
		}
		return oopsie.In(role.ServiceName).Wrapf(ctx, err, "selecting role %s", roleID)
	}
	if existing.SystemRole {
		return role.ErrRoleImmutable.New(ctx, "system roles are immutable")
	}
	return s.insertRolePermissions(ctx, roleID, permissions)
}

// BootstrapRolePermissions replaces a managed role's permission set without
// the system-role immutability check. Startup bootstrap uses it to keep
// code-defined roles (super-admin, service principals) in sync.
func (s *Store) BootstrapRolePermissions(ctx context.Context, roleID uuid.UUID, permissions []*authPB.Permission) error {
	if roleID == uuid.Nil {
		return role.ErrRoleInvalidData.Wrapf(ctx, nil, "role ID must be specified")
	}
	return s.insertRolePermissions(ctx, roleID, permissions)
}

func (s *Store) insertRolePermissions(ctx context.Context, roleID uuid.UUID, permissions []*authPB.Permission) error {
	isAllowed := make([]bool, len(permissions))
	resourceTypes := make([]int32, len(permissions))
	actionTypes := make([]int32, len(permissions))
	objectIDs := make([]uuid.UUID, len(permissions))
	objectIDValid := make([]bool, len(permissions))
	for i, perm := range permissions {
		if err := s.permissions.ValidatePermission(perm); err != nil {
			return role.ErrRoleInvalidData.Wrapf(ctx, err, "invalid permission at index %d", i)
		}
		isAllowed[i] = perm.IsAllowed
		resourceTypes[i] = int32(perm.ResourceType)
		actionTypes[i] = int32(perm.ActionType)
		objectID := perm.GetObjectIdUUID()
		objectIDs[i] = objectID.UUID
		objectIDValid[i] = objectID.Valid
	}
	if err := s.db.InsertRolePermissions(ctx, sqlDB.InsertRolePermissionsParams{
		RoleID:        roleID,
		IsAllowed:     isAllowed,
		ResourceType:  resourceTypes,
		ActionType:    actionTypes,
		ObjectID:      objectIDs,
		ObjectIDValid: objectIDValid,
	}); err != nil {
		return oopsie.In(role.ServiceName).Wrapf(ctx, err, "setting permissions for role %s", roleID)
	}
	return nil
}

func (s *Store) GetRolePermissions(ctx context.Context, roleID uuid.UUID) ([]*authPB.Permission, error) {
	perms, err := s.db.SelectRolePermissions(ctx, roleID)
	if err != nil {
		return nil, oopsie.In(role.ServiceName).Wrapf(ctx, err, "selecting permissions for role %s", roleID)
	}
	protoPerms := make([]*authPB.Permission, len(perms))
	for i, perm := range perms {
		protoPerm, err := role.PermissionModelToProto(&perm)
		if err != nil {
			return nil, err
		}
		protoPerms[i] = protoPerm
	}
	return protoPerms, nil
}
