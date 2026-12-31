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
	"github.com/otpki/otpki/internal/services/auth/oidcprovider"
	"github.com/otpki/otpki/pkg/tenancy"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store struct {
	db database.Querier
}

func NewStore(db database.Querier) *Store { return &Store{db: db} }

func (s *Store) toProto(ctx context.Context, model *sqlDB.OidcProvider) (*authPB.OIDCProvider, error) {
	_ = ctx // Only Enterprise reads installation context for managed providers.
	p, err := oidcprovider.ModelToProto(model)
	return p, err
}

func (s *Store) CreateOIDCProvider(ctx context.Context, provider *authPB.OIDCProvider) (uuid.UUID, error) {
	model, err := oidcprovider.ProtoToModel(provider)
	if err != nil {
		return uuid.UUID{}, oidcprovider.ErrOIDCProviderInvalidData.Wrap(ctx, err)
	}
	id, err := s.db.InsertOIDCProvider(ctx, sqlDB.OidcProviderToInsertParams(model))
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.UUID{}, oidcprovider.ErrOIDCProviderAlreadyExists.Wrap(ctx, err)
		}
		return uuid.UUID{}, oopsie.In(oidcprovider.ServiceName).Wrap(ctx, err)
	}
	return id, nil
}

func (s *Store) GetOIDCProvider(ctx context.Context, id uuid.UUID) (*authPB.OIDCProvider, error) {
	model, err := s.db.SelectOIDCProvider(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, oidcprovider.ErrOIDCProviderNotFound.Wrapf(ctx, err, "selecting OIDC provider %s", id)
		}
		return nil, oopsie.In(oidcprovider.ServiceName).Wrapf(ctx, err, "selecting OIDC provider %s", id)
	}
	return s.toProto(ctx, &model)
}

func (s *Store) GetOIDCProviderByIssuer(ctx context.Context, issuerURL string) (*authPB.OIDCProvider, error) {
	model, err := s.db.SelectOIDCProviderByIssuer(ctx, issuerURL)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, oidcprovider.ErrOIDCProviderNotFound.Wrapf(ctx, err, "selecting OIDC provider by issuer %s", issuerURL)
		}
		return nil, oopsie.In(oidcprovider.ServiceName).Wrapf(ctx, err, "selecting OIDC provider by issuer %s", issuerURL)
	}
	return s.toProto(ctx, &model)
}

func (s *Store) GetOIDCProviderByName(ctx context.Context, name string) (*authPB.OIDCProvider, error) {
	model, err := s.db.SelectOIDCProviderByName(ctx, name)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, oidcprovider.ErrOIDCProviderNotFound.Wrapf(ctx, err, "selecting OIDC provider by name %s", name)
		}
		return nil, oopsie.In(oidcprovider.ServiceName).Wrapf(ctx, err, "selecting OIDC provider by name %s", name)
	}
	return s.toProto(ctx, &model)
}

func (s *Store) UpdateOIDCProvider(ctx context.Context, provider *authPB.OIDCProvider, updateMask *fieldmaskpb.FieldMask) error {
	model, err := oidcprovider.ProtoToModel(provider)
	if err != nil {
		return oidcprovider.ErrOIDCProviderInvalidData.Wrap(ctx, err)
	}

	// update in database
	_, err = s.db.UpdateOIDCProvider(ctx, sqlDB.OidcProviderToUpdateParams(model, updateMask))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return oidcprovider.ErrOIDCProviderNotFound.Wrapf(ctx, err, "updating OIDC provider %s", provider.GetIdUUID())
		}
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return oidcprovider.ErrOIDCProviderAlreadyExists.Wrap(ctx, err)
		}
		return oopsie.In(oidcprovider.ServiceName).Wrapf(ctx, err, "updating OIDC provider %s", provider.GetIdUUID())
	}
	return nil
}

func (s *Store) DeleteOIDCProvider(ctx context.Context, id uuid.UUID) error {
	if err := s.db.DeleteOIDCProvider(ctx, id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return oidcprovider.ErrOIDCProviderNotFound.Wrapf(ctx, err, "deleting OIDC provider %s", id)
		}
		return oopsie.In(oidcprovider.ServiceName).Wrapf(ctx, err, "deleting OIDC provider %s", id)
	}
	return nil
}

func (s *Store) GetOIDCProviderList(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.OIDCProvider, *queryPB.PaginationResponse, error) {
	data, meta, err := paginate.ProtoPaginate(
		ctx,
		s.db.Conn(),
		nil,
		"oidc_providers",
		query,
		func(model *sqlDB.OidcProvider) (*authPB.OIDCProvider, error) { return s.toProto(ctx, model) },
	)
	if err != nil {
		return nil, nil, oopsie.In(oidcprovider.ServiceName).Wrap(ctx, err)
	}
	return data, meta, nil
}

func (s *Store) GetOIDCProviderNames(ctx context.Context) ([]string, error) {
	// Login discovery needs only the current names. Avoid loading provider
	// credentials or relying on the admin list's page size for this projection.
	names, err := s.db.SelectOIDCProviderNames(ctx, tenancy.OrStandalone(ctx).TenantID())
	if err != nil {
		return nil, oopsie.In(oidcprovider.ServiceName).Wrap(ctx, err)
	}
	return names, nil
}
