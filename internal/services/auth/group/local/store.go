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
	"github.com/otpki/otpki/internal/services/auth/group"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store struct {
	db database.Querier
}

func NewStore(db database.Querier) *Store {
	return &Store{db: db}
}

func (s *Store) CreateGroup(ctx context.Context, groupProto *authPB.Group) (uuid.UUID, error) {
	model, err := group.ProtoToModel(groupProto)
	if err != nil {
		return uuid.UUID{}, group.ErrGroupInvalidData.Wrap(ctx, err)
	}
	id, err := s.db.InsertGroup(ctx, sqlDB.GroupToInsertParams(model))
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.UUID{}, group.ErrGroupAlreadyExists.Wrap(ctx, err)
		}
		return uuid.UUID{}, oopsie.In(group.ServiceName).Wrap(ctx, err)
	}
	return id, nil
}

func (s *Store) GetGroup(ctx context.Context, id uuid.UUID) (*authPB.Group, error) {
	model, err := s.db.SelectGroup(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, group.ErrGroupNotFound.Wrapf(ctx, err, "selecting group %s", id)
		}
		return nil, oopsie.In(group.ServiceName).Wrapf(ctx, err, "selecting group %s", id)
	}
	return group.ModelToProto(&model)
}

func (s *Store) GetManyGroups(ctx context.Context, ids []uuid.UUID) ([]*authPB.Group, error) {
	models, err := s.db.SelectManyGroups(ctx, ids)
	if err != nil {
		return nil, oopsie.In(group.ServiceName).Wrap(ctx, err)
	}
	groups := make([]*authPB.Group, len(models))
	for i, model := range models {
		groups[i], err = group.ModelToProto(&model)
		if err != nil {
			return nil, err
		}
	}
	return groups, nil
}

func (s *Store) UpdateGroup(ctx context.Context, groupProto *authPB.Group, updateMask *fieldmaskpb.FieldMask) error {
	model, err := group.ProtoToModel(groupProto)
	if err != nil {
		return group.ErrGroupInvalidData.Wrap(ctx, err)
	}

	// update in database
	_, err = s.db.UpdateGroup(ctx, sqlDB.GroupToUpdateParams(model, updateMask))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return group.ErrGroupNotFound.Wrapf(ctx, err, "updating group %s", groupProto.GetIdUUID())
		}
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return group.ErrGroupAlreadyExists.Wrap(ctx, err)
		}
		return oopsie.In(group.ServiceName).Wrapf(ctx, err, "updating group %s", groupProto.GetIdUUID())
	}
	return nil
}

func (s *Store) DeleteGroup(ctx context.Context, id uuid.UUID) error {
	if err := s.db.DeleteGroup(ctx, id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return group.ErrGroupNotFound.Wrapf(ctx, err, "deleting group %s", id)
		}
		return oopsie.In(group.ServiceName).Wrapf(ctx, err, "deleting group %s", id)
	}
	return nil
}

func (s *Store) GetGroupList(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.Group, *queryPB.PaginationResponse, error) {
	data, meta, err := paginate.ProtoPaginate(
		ctx,
		s.db.Conn(),
		nil,
		"groups",
		query,
		group.ModelToProto,
	)
	if err != nil {
		return nil, nil, oopsie.In(group.ServiceName).Wrap(ctx, err)
	}
	return data, meta, nil
}
