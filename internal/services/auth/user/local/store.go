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
	"github.com/otpki/otpki/internal/services/auth/user"
	"github.com/otpki/otpki/pkg/pgx/utils"
	"github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store struct {
	db database.Querier
}

func NewStore(db database.Querier) *Store {
	return &Store{db: db}
}

func (s *Store) CreateUser(ctx context.Context, userProto *authPB.User) (uuid.UUID, error) {
	model, err := user.ProtoToModel(userProto)
	if err != nil {
		return uuid.UUID{}, user.ErrUserInvalidData.Wrap(ctx, err)
	}
	insertParam := sqlDB.UserToInsertParams(model)
	insertParam.Groups = userProto.GetGroupsUUID()
	insertParam.Roles = userProto.GetRolesUUID()
	eeModelID, err := s.db.InsertUser(ctx, insertParam)
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.UUID{}, user.ErrUserAlreadyExists.Wrap(ctx, err)
		}
		return uuid.UUID{}, oopsie.In(user.ServiceName).Wrap(ctx, err)
	}
	return eeModelID, nil
}

func (s *Store) GetUser(ctx context.Context, id uuid.UUID) (*authPB.User, error) {
	model, err := s.db.SelectUser(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, user.ErrUserNotFound.Wrapf(ctx, err, "selecting user %s", id)
		}
		return nil, oopsie.In(user.ServiceName).Wrapf(ctx, err, "selecting user %s", id)
	}
	return user.ModelToProto(&model.User, model.Groups, model.Roles)
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (*authPB.User, error) {
	model, err := s.db.SelectUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, user.ErrUserNotFound.Wrapf(ctx, err, "selecting user by username %s", username)
		}
		return nil, oopsie.In(user.ServiceName).Wrapf(ctx, err, "selecting user by username %s", username)
	}
	return user.ModelToProto(&model.User, model.Groups, model.Roles)
}

func (s *Store) GetUserByOIDCSubjectAndIssuer(ctx context.Context, sub string, iss string) (*authPB.User, error) {
	model, err := s.db.SelectUserByOIDCSubjectAndIssuer(ctx, sqlDB.SelectUserByOIDCSubjectAndIssuerParams{
		OidcSubject: sub,
		OidcIssuer:  iss,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, user.ErrUserNotFound.Wrap(ctx, err)
		}
		return nil, oopsie.In(user.ServiceName).Wrap(ctx, err)
	}
	return user.ModelToProto(&model.User, model.Groups, model.Roles)
}

func (s *Store) UpdateUser(ctx context.Context, userProto *authPB.User, updateMask *fieldmaskpb.FieldMask) error {
	model, err := user.ProtoToModel(userProto)
	if err != nil {
		return user.ErrUserInvalidData.Wrap(ctx, err)
	}
	updateParam := sqlDB.UserToUpdateParams(model, updateMask)
	updateParam.Groups = userProto.GetGroupsUUID()
	updateParam.Roles = userProto.GetRolesUUID()

	updatedFieldMask, err := utils.BuildConditionalFieldMask(updateMask, updateParam.FieldMask, []string{"groups", "roles"})
	if err != nil {
		return oopsie.In(user.ServiceName).Wrap(ctx, err)
	}
	updateParam.FieldMask = updatedFieldMask
	_, err = s.db.UpdateUser(ctx, updateParam)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return user.ErrUserNotFound.Wrapf(ctx, err, "updating user %s", userProto.GetIdUUID())
		}
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return user.ErrUserAlreadyExists.Wrap(ctx, err)
		}
		return oopsie.In(user.ServiceName).Wrapf(ctx, err, "updating user %s", userProto.GetIdUUID())
	}
	return nil
}

func (s *Store) DeleteUser(ctx context.Context, id uuid.UUID) error {
	if err := s.db.DeleteUser(ctx, id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return user.ErrUserNotFound.Wrapf(ctx, err, "deleting user %s", id)
		}
		return oopsie.In(user.ServiceName).Wrapf(ctx, err, "deleting user %s", id)
	}
	return nil
}

func (s *Store) GetCurrentUser(ctx context.Context) (*authPB.User, error) {
	principal, ok := auth.UserPrincipalFromContext(ctx)
	if !ok || principal == nil || principal.User == nil {
		return nil, auth.ErrUnauthenticated
	}

	if principal.IsAnonymous() { // NOTE: Anonymous is a shim, not a seeded user in db
		return principal.User, nil
	}
	return s.GetUser(ctx, principal.User.GetIdUUID())
}

func (s *Store) CheckCurrentUserPermission(ctx context.Context, resource authPB.Resource, action authPB.Action) (bool, error) {
	err := auth.RequirePermission(ctx, resource, action, uuid.UUID{})
	if err == nil {
		return true, nil
	}
	if errors.Is(err, auth.ErrUnauthorized) || errors.Is(err, auth.ErrUnauthenticated) {
		return false, nil
	}
	return false, err
}

func (s *Store) GetUserList(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.User, *queryPB.PaginationResponse, error) {
	joinConfig := &paginate.ExtendedJoinConfig{
		AdditionalColumns: []string{
			"COALESCE((SELECT ARRAY_AGG(group_id) FROM users_groups WHERE user_id = users.id), '{}')::uuid[] AS groups",
			"COALESCE((SELECT ARRAY_AGG(role_id) FROM users_roles WHERE user_id = users.id), '{}')::uuid[] AS roles",
		},
	}

	data, meta, err := paginate.ProtoPaginateExtended(
		ctx,
		s.db.Conn(),
		nil,
		"users",
		query,
		user.ModelToProtoWithAdditionalData,
		joinConfig,
	)
	if err != nil {
		return nil, nil, oopsie.In(user.ServiceName).Wrap(ctx, err)
	}
	return data, meta, nil
}
