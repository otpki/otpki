package local

import (
	"context"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/issuance/key"
	"github.com/otpki/otpki/pkg/pgx/utils"
	"github.com/otpki/pgprotopaginate/paginate"
)

func (s *Store) ImportKeys(ctx context.Context, page []*keyPB.Key, _ bool) (int64, error) {
	all := make([]sqlDB.MassInsertKeyBatchParams, 0, len(page))
	for _, v := range page {
		params, err := convertForImport(v)
		if err != nil {
			return 0, err
		}
		all = append(all, *params)
	}
	return s.db.MassInsertKeyBatch(ctx, all)
}

func (s *Store) ExportKeys(ctx context.Context, query *queryv1.PaginationRequest) ([]*keyPB.Key, *queryv1.PaginationResponse, error) {
	return paginate.ProtoPaginate(ctx, s.db.Conn(), nil, "keys", query, key.ModelToProto)
}

func convertForImport(keyProto *keyPB.Key) (*sqlDB.MassInsertKeyBatchParams, error) {
	model, err := key.ProtoToModel(keyProto)
	if err != nil {
		return nil, err
	}
	model.CreatedAt = utils.PGXTimestamptz(new(keyProto.GetCreatedAt().AsTime()))
	return &sqlDB.MassInsertKeyBatchParams{
		ID:                 model.ID,
		CreatedAt:          model.CreatedAt,
		Name:               model.Name,
		Description:        model.Description,
		KeyType:            model.KeyType,
		KeyDriverType:      model.KeyDriverType,
		PublicKeyData:      model.PublicKeyData,
		PublicKeyHash:      model.PublicKeyHash,
		KeyConfigData:      model.KeyConfigData,
		KeyStorageConfigID: model.KeyStorageConfigID,
	}, nil
}
