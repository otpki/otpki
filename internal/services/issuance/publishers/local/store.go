package local

import (
	"context"
	"errors"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"buf.build/go/protovalidate"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/otpki/otpki-pkg/oopsie"
	publisherv1 "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
	plugins "github.com/otpki/otpki/pkg/sdk/plugin/publisher"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store struct {
	db           database.Querier
	envCryptoSvc envcrypto.Service
	validator    protovalidate.Validator
	plugins      map[string]plugins.PublisherPlugin
	registry     publishers.Registry
}

func NewStore(db database.Querier, envCryptoSvc envcrypto.Service, validator protovalidate.Validator, pluginMap map[string]plugins.PublisherPlugin, registry publishers.Registry) *Store {
	return &Store{db: db, envCryptoSvc: envCryptoSvc, validator: validator, plugins: pluginMap, registry: registry}
}

func (s *Store) validatePublisher(ctx context.Context, publisher *publisherv1.Publisher) error {
	if err := s.registry.ValidatePublisher(ctx, publisher, s.validator); err != nil {
		return err
	}
	plugin, ok := s.plugins[publisher.GetPublisherType()]
	if !ok {
		return publishers.ErrPublisherInvalidData.Errorf(ctx, "unsupported publisher type %q", publisher.GetPublisherType())
	}
	if plugin.PublisherType() != publisher.GetPublisherType() {
		return publishers.ErrPublisherInvalidData.Errorf(ctx, "publisher plugin type %q does not match %q", plugin.PublisherType(), publisher.GetPublisherType())
	}
	return plugin.ValidateConfig(ctx, publisher)
}

func (s *Store) CreatePublisher(ctx context.Context, publisher *publisherv1.Publisher) (uuid.UUID, error) {
	if err := s.validatePublisher(ctx, publisher); err != nil {
		return uuid.Nil, err
	}
	model, err := publishers.ProtoToModel(publisher)
	if err != nil {
		return uuid.Nil, publishers.ErrPublisherInvalidData.Wrap(ctx, err)
	}
	if err := envcrypto.EncryptFields(ctx, model, s.envCryptoSvc, publishers.EncryptedPublisherFields); err != nil {
		return uuid.Nil, oopsie.In(publishers.ServiceName).Wrap(ctx, err)
	}
	id, err := s.db.InsertPublisher(ctx, sqlDB.PublisherToInsertParams(model))
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.Nil, publishers.ErrPublisherAlreadyExists.Wrap(ctx, err)
		}
		return uuid.Nil, oopsie.In(publishers.ServiceName).Wrap(ctx, err)
	}
	return id, nil
}

func (s *Store) GetPublisher(ctx context.Context, id uuid.UUID) (*publisherv1.Publisher, error) {
	model, err := s.db.SelectPublisher(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, publishers.ErrPublisherNotFound.Wrapf(ctx, err, "selecting publisher %s", id)
		}
		return nil, oopsie.In(publishers.ServiceName).Wrapf(ctx, err, "selecting publisher %s", id)
	}
	if err := envcrypto.DecryptFields(ctx, &model, s.envCryptoSvc, publishers.EncryptedPublisherFields); err != nil {
		return nil, oopsie.In(publishers.ServiceName).Wrapf(ctx, err, "decrypting publisher %s", id)
	}
	publisher, err := publishers.ModelToProto(&model)
	if err != nil {
		return nil, publishers.ErrPublisherInvalidData.Wrapf(ctx, err, "converting publisher %s to proto", id)
	}
	return publisher, nil
}

func (s *Store) UpdatePublisher(ctx context.Context, publisher *publisherv1.Publisher, updateMask *fieldmaskpb.FieldMask) error {
	if err := s.validatePublisher(ctx, publisher); err != nil {
		return err
	}
	model, err := publishers.ProtoToModel(publisher)
	if err != nil {
		return publishers.ErrPublisherInvalidData.Wrap(ctx, err)
	}
	if err := envcrypto.EncryptFields(ctx, model, s.envCryptoSvc, publishers.EncryptedPublisherFields); err != nil {
		return oopsie.In(publishers.ServiceName).Wrap(ctx, err)
	}
	if _, err := s.db.UpdatePublisher(ctx, sqlDB.PublisherToUpdateParams(model, updateMask)); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return publishers.ErrPublisherNotFound.Wrapf(ctx, err, "updating publisher %s", publisher.GetIdUUID())
		}
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return publishers.ErrPublisherAlreadyExists.Wrap(ctx, err)
		}
		return oopsie.In(publishers.ServiceName).Wrapf(ctx, err, "updating publisher %s", publisher.GetIdUUID())
	}
	return nil
}

func (s *Store) DeletePublisher(ctx context.Context, id uuid.UUID) error {
	if err := s.db.DeletePublisher(ctx, id); err != nil {
		return oopsie.In(publishers.ServiceName).Wrapf(ctx, err, "deleting publisher %s", id)
	}
	return nil
}

func (s *Store) GetPublisherList(ctx context.Context, query *queryv1.PaginationRequest) ([]*publisherv1.Publisher, *queryv1.PaginationResponse, error) {
	publishersPage, metadata, err := paginate.ProtoPaginate(
		ctx,
		s.db.Conn(),
		nil,
		"publishers",
		query,
		func(model *sqlDB.Publisher) (*publisherv1.Publisher, error) {
			if err := envcrypto.DecryptFields(ctx, model, s.envCryptoSvc, publishers.EncryptedPublisherFields); err != nil {
				return nil, err
			}
			return publishers.ModelToProto(model)
		},
	)
	if err != nil {
		return nil, nil, err
	}
	return publishersPage, metadata, nil
}
