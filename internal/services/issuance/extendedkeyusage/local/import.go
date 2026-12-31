package local

import (
	"context"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	extPB "github.com/otpki/otpki/gen/otpki/common/core/extended_key_usage/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/issuance/extendedkeyusage"
	"github.com/otpki/otpki/pkg/pgx/utils"
	"github.com/otpki/pgprotopaginate/paginate"
)

func (s *Store) ImportCustomExtendedKeyUsages(ctx context.Context, page []*extPB.CustomExtKeyUsage, _ bool) (int64, error) {
	all := make([]sqlDB.MassInsertCustomExtendedKeyUsageBatchParams, 0, len(page))
	for _, v := range page {
		params, err := convertForImport(v)
		if err != nil {
			return 0, err
		}
		all = append(all, *params)
	}
	return s.db.MassInsertCustomExtendedKeyUsageBatch(ctx, all)
}

func (s *Store) ExportCustomExtendedKeyUsages(ctx context.Context, query *queryv1.PaginationRequest) ([]*extPB.CustomExtKeyUsage, *queryv1.PaginationResponse, error) {
	return paginate.ProtoPaginate(ctx, s.db.Conn(), nil, "custom_extended_key_usages", query, extendedkeyusage.ModelToProto)
}

func convertForImport(proto *extPB.CustomExtKeyUsage) (*sqlDB.MassInsertCustomExtendedKeyUsageBatchParams, error) {
	model, err := extendedkeyusage.ProtoToModel(proto)
	if err != nil {
		return nil, err
	}
	return &sqlDB.MassInsertCustomExtendedKeyUsageBatchParams{
		ID:          model.ID,
		CreatedAt:   utils.PGXTimestamptz(new(proto.GetCreatedAt().AsTime())),
		Oid:         model.Oid,
		Name:        model.Name,
		Description: model.Description,
	}, nil
}
