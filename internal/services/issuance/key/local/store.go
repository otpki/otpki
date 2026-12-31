package local

import (
	"context"
	"errors"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/otpki/otpki-pkg/oopsie"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/issuance/key"
	"github.com/otpki/otpki/internal/services/issuance/keystorageconfig"
	"github.com/otpki/pgprotopaginate/paginate"
)

type Store struct {
	db       database.Querier
	kscStore keystorageconfig.Store
}

func NewStore(db database.Querier, kscStore keystorageconfig.Store) *Store {
	return &Store{
		db:       db,
		kscStore: kscStore,
	}
}

func (s *Store) GetKeyModel(ctx context.Context, id uuid.UUID) (*keyPB.Key, error) {
	keyModel, err := s.db.SelectKey(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, key.ErrKeyNotFound.Wrapf(ctx, err, "selecting crypto key %s", id)
		}
		return nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "selecting crypto key %s", id)
	}
	proto, err := key.ModelToProto(&keyModel)
	if err != nil {
		return nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "converting key %s to proto", id)
	}
	return proto, nil
}

func (s *Store) GetKeyModelByName(ctx context.Context, name string) (*keyPB.Key, error) {
	keyModel, err := s.db.SelectKeyByName(ctx, name)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, key.ErrKeyNotFound.Wrapf(ctx, err, "selecting key %q", name)
		}
		return nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "selecting key %q", name)
	}
	proto, err := key.ModelToProto(&keyModel)
	if err != nil {
		return nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "converting key %q to proto", name)
	}
	return proto, nil
}

func (s *Store) GetKeyList(ctx context.Context, query *queryPB.PaginationRequest) ([]*keyPB.Key, *queryPB.PaginationResponse, error) {
	data, meta, err := paginate.ProtoPaginate(
		ctx,
		s.db.Conn(),
		nil,
		"keys",
		query,
		key.ModelToProto,
	)
	if err != nil {
		return nil, nil, oopsie.In(key.ServiceName).Wrap(ctx, err)
	}
	return data, meta, nil
}

func (s *Store) GetKeyByPublicKeyHash(ctx context.Context, issuerKeyHashHex string) ([]*keyPB.Key, error) {
	keyRows, err := s.db.SelectKeysByPublicKeyHash(ctx, issuerKeyHashHex)
	if err != nil {
		return nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "fetching keys by public key hash %q", issuerKeyHashHex)
	}
	var keys []*keyPB.Key
	for _, row := range keyRows {
		keyProto, err := key.ModelToProto(&row)
		if err != nil {
			return nil, oopsie.In(key.ServiceName).Wrapf(ctx, err, "converting key %s to proto", row.ID)
		}
		keys = append(keys, keyProto)
	}
	return keys, nil
}
