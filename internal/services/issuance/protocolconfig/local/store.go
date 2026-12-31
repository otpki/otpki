package local

import (
	"context"
	"errors"
	"regexp"
	"strings"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	protocolConfigPB "github.com/otpki/otpki/gen/otpki/common/core/protocol_config/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/issuance/protocolconfig"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/proto"
)

var protocolIDPattern = regexp.MustCompile(`^[a-z](?:[a-z0-9._-]*[a-z0-9])?$`)

type Store struct {
	db        database.Querier
	validator protocolconfig.Validator
}

func NewStore(db database.Querier, validator protocolconfig.Validator) *Store {
	return &Store{db: db, validator: validator}
}

func validProtocolType(protocolType string) bool {
	return protocolIDPattern.MatchString(protocolType)
}

func validate(ctx context.Context, config *protocolConfigPB.ProtocolConfig) error {
	if config == nil || strings.TrimSpace(config.Name) == "" || !validProtocolType(config.ProtocolType) || config.ConfigData == nil {
		return protocolconfig.ErrInvalidData.Wrap(ctx, errors.New("invalid protocol config"))
	}
	return nil
}

func (s *Store) CreateProtocolConfig(ctx context.Context, config *protocolConfigPB.ProtocolConfig) (uuid.UUID, error) {
	if err := validate(ctx, config); err != nil {
		return uuid.Nil, err
	}
	if s.validator != nil {
		if err := s.validator(ctx, config, s); err != nil {
			return uuid.Nil, err
		}
	}
	model, err := protocolconfig.RecordToModel(config)
	if err != nil {
		return uuid.Nil, protocolconfig.ErrInvalidData.Wrap(ctx, err)
	}
	created, err := s.db.InsertProtocolConfig(ctx, sqlDB.ProtocolConfigToInsertParams(model))
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.Nil, protocolconfig.ErrAlreadyExists.Wrap(ctx, err)
		}
		return uuid.Nil, err
	}
	return created.ID, nil
}

func (s *Store) GetProtocolConfig(ctx context.Context, id uuid.UUID, protocolType string) (*protocolConfigPB.ProtocolConfig, error) {
	if !validProtocolType(protocolType) {
		return nil, protocolconfig.ErrInvalidData.Wrap(ctx, errors.New("invalid protocol type"))
	}
	model, err := s.db.SelectProtocolConfig(ctx, sqlDB.SelectProtocolConfigParams{ID: id, ProtocolType: protocolType})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, protocolconfig.ErrNotFound.Wrap(ctx, err)
		}
		return nil, err
	}
	return protocolconfig.ModelToProto(&model)
}

func (s *Store) GetProtocolConfigByName(ctx context.Context, protocolType, name string) (*protocolConfigPB.ProtocolConfig, error) {
	if !validProtocolType(protocolType) || strings.TrimSpace(name) == "" {
		return nil, protocolconfig.ErrInvalidData.Wrap(ctx, errors.New("invalid protocol config lookup"))
	}
	model, err := s.db.SelectProtocolConfigByName(ctx, sqlDB.SelectProtocolConfigByNameParams{ProtocolType: protocolType, Name: name})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, protocolconfig.ErrNotFound.Wrap(ctx, err)
		}
		return nil, err
	}
	return protocolconfig.ModelToProto(&model)
}

func (s *Store) UpdateProtocolConfig(ctx context.Context, config *protocolConfigPB.ProtocolConfig) error {
	if err := validate(ctx, config); err != nil {
		return err
	}
	if s.validator != nil {
		if err := s.validator(ctx, config, s); err != nil {
			return err
		}
	}
	data, err := protocolconfig.MarshalConfigData(config)
	if err != nil {
		return protocolconfig.ErrInvalidData.Wrap(ctx, err)
	}
	_, err = s.db.UpdateProtocolConfig(ctx, sqlDB.UpdateProtocolConfigParams{
		ID: config.GetIdUUID(), Name: config.Name, ConfigData: data, ProtocolType: config.ProtocolType,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return protocolconfig.ErrNotFound.Wrap(ctx, err)
		}
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return protocolconfig.ErrAlreadyExists.Wrap(ctx, err)
		}
		return err
	}
	return nil
}

func (s *Store) DeleteProtocolConfig(ctx context.Context, id uuid.UUID, protocolType string) error {
	if !validProtocolType(protocolType) {
		return protocolconfig.ErrInvalidData.Wrap(ctx, errors.New("invalid protocol type"))
	}
	rows, err := s.db.DeleteProtocolConfig(ctx, sqlDB.DeleteProtocolConfigParams{ID: id, ProtocolType: protocolType})
	if err != nil {
		return err
	}
	if rows == 0 {
		return protocolconfig.ErrNotFound.Wrap(ctx, errors.New("protocol config not found"))
	}
	return nil
}

func (s *Store) GetProtocolConfigList(ctx context.Context, protocolType string, query *queryPB.PaginationRequest) ([]*protocolConfigPB.ProtocolConfig, *queryPB.PaginationResponse, error) {
	if !validProtocolType(protocolType) {
		return nil, nil, protocolconfig.ErrInvalidData.Wrap(ctx, errors.New("invalid protocol type"))
	}
	query = scopePaginationRequest(query, protocolType)
	return paginate.ProtoPaginate(
		ctx, s.db.Conn(), nil, "protocol_configs", query,
		protocolconfig.ModelToProto,
	)
}

func scopePaginationRequest(query *queryPB.PaginationRequest, protocolType string) *queryPB.PaginationRequest {
	if query == nil {
		query = &queryPB.PaginationRequest{}
	} else {
		query = proto.CloneOf(query)
	}

	// protocol_type is a server-owned tenant discriminator. Remove every
	// caller-supplied constraint for that column before appending the single
	// authoritative equality filter, keeping caller filters from conflicting
	// with the requested protocol type.
	query.Filters = removeProtocolTypeFilters(query.Filters)
	for _, group := range query.FilterGroups {
		if group != nil {
			group.Filters = removeProtocolTypeFilters(group.Filters)
		}
	}
	query.Filters = append(query.Filters, &queryPB.Filter{
		Column:   "protocol_type",
		Operator: queryPB.FilterOperator_FILTER_OPERATOR_EQUALS,
		Values:   []*queryPB.FilterValue{{StringValue: protocolType}},
	})
	return query
}

func removeProtocolTypeFilters(filters []*queryPB.Filter) []*queryPB.Filter {
	result := filters[:0]
	for _, filter := range filters {
		if filter == nil || filter.Column == "protocol_type" || filter.Column == "protocolType" {
			continue
		}
		result = append(result, filter)
	}
	return result
}
