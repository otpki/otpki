package local

import (
	"context"
	"errors"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/otpki/otpki-pkg/oopsie"
	extPB "github.com/otpki/otpki/gen/otpki/common/core/extended_key_usage/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/issuance/extendedkeyusage"
	"github.com/otpki/otpki/pkg/converters"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store struct {
	db database.Querier
}

func NewStore(db database.Querier) *Store {
	return &Store{db: db}
}

func (s *Store) CreateCustomExtendedKeyUsage(ctx context.Context, ekuMsg *extPB.CustomExtKeyUsage) (uuid.UUID, error) {
	// Validate OID format
	if _, err := converters.StringToOID(ekuMsg.Oid); err != nil {
		return uuid.UUID{}, extendedkeyusage.ErrExtendedKeyUsageInvalidData.Wrapf(ctx, err, "validating extended key usage OID")
	}

	// Create the extended key usage
	// convert to a model template
	model, err := extendedkeyusage.ProtoToModel(ekuMsg)
	if err != nil {
		return uuid.UUID{}, extendedkeyusage.ErrExtendedKeyUsageInvalidData.Wrap(ctx, err)
	}
	id, err := s.db.InsertCustomExtendedKeyUsage(ctx, sqlDB.CustomExtendedKeyUsageToInsertParams(model))
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.UUID{}, extendedkeyusage.ErrExtendedKeyUsageAlreadyExists.Wrap(ctx, err)
		}
		return uuid.UUID{}, oopsie.In(extendedkeyusage.ServiceName).Wrap(ctx, err)
	}
	return id, nil
}

func (s *Store) GetCustomExtendedKeyUsage(ctx context.Context, id uuid.UUID) (*extPB.CustomExtKeyUsage, error) {
	ext, err := s.db.SelectCustomExtendedKeyUsage(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, extendedkeyusage.ErrExtendedKeyUsageNotFound.Wrapf(ctx, err, "selecting extended key usage %s", id)
		}
		return nil, oopsie.In(extendedkeyusage.ServiceName).Wrapf(ctx, err, "selecting extended key usage %s", id)
	}
	protoExt, err := extendedkeyusage.ModelToProto(&ext)
	if err != nil {
		return nil, oopsie.In(extendedkeyusage.ServiceName).Wrapf(ctx, err, "converting extended key usage %s to proto", id)
	}
	return protoExt, nil
}

func (s *Store) GetCustomExtendedKeyUsageList(ctx context.Context, query *queryPB.PaginationRequest) ([]*extPB.CustomExtKeyUsage, *queryPB.PaginationResponse, error) {
	return paginate.ProtoPaginate(
		ctx,
		s.db.Conn(),
		nil,
		"custom_extended_key_usages",
		query,
		extendedkeyusage.ModelToProto,
	)
}

func (s *Store) UpdateCustomExtendedKeyUsage(ctx context.Context, data *extPB.CustomExtKeyUsage, updateMask *fieldmaskpb.FieldMask) error {
	model, err := extendedkeyusage.ProtoToModel(data)
	if err != nil {
		return extendedkeyusage.ErrExtendedKeyUsageInvalidData.Wrap(ctx, err)
	}
	_, err = s.db.UpdateCustomExtendedKeyUsage(ctx, sqlDB.CustomExtendedKeyUsageToUpdateParams(model, updateMask))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return extendedkeyusage.ErrExtendedKeyUsageNotFound.Wrapf(ctx, err, "updating extended key usage %s", data.GetIdUUID())
		}
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return extendedkeyusage.ErrExtendedKeyUsageAlreadyExists.Wrap(ctx, err)
		}
		return oopsie.In(extendedkeyusage.ServiceName).Wrapf(ctx, err, "updating extended key usage %s", data.GetIdUUID())
	}
	return nil
}

func (s *Store) DeleteCustomExtendedKeyUsage(ctx context.Context, id uuid.UUID) error {
	if err := s.db.DeleteCustomExtendedKeyUsage(ctx, id); err != nil {
		return oopsie.In(extendedkeyusage.ServiceName).Wrapf(ctx, err, "deleting extended key usage %s", id)
	}
	return nil
}

func (s *Store) GetCustomExtendedKeyUsages(ctx context.Context, ids []uuid.UUID) ([]*extPB.CustomExtKeyUsage, error) {
	ekus, err := s.db.SelectManyCustomExtendedKeyUsages(ctx, ids)
	if err != nil {
		return nil, oopsie.In(extendedkeyusage.ServiceName).Wrap(ctx, err)
	}
	var result []*extPB.CustomExtKeyUsage
	for _, eku := range ekus {
		protoEku, err := extendedkeyusage.ModelToProto(&eku)
		if err != nil {
			return nil, oopsie.In(extendedkeyusage.ServiceName).Wrapf(ctx, err, "converting extended key usage %s to proto", eku.ID)
		}
		result = append(result, protoEku)
	}
	return result, nil
}
