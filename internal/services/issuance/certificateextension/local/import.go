package local

import (
	"context"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	extPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_extension/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/issuance/certificateextension"
	"github.com/otpki/otpki/pkg/pgx/utils"
	"github.com/otpki/pgprotopaginate/paginate"
)

func (s *Store) ImportCertificateExtensions(ctx context.Context, page []*extPB.CustomCertificateExtension, _ bool) (int64, error) {
	all := make([]sqlDB.MassInsertCustomCertificateExtensionBatchParams, 0, len(page))
	for _, v := range page {
		params, err := convertForImport(v)
		if err != nil {
			return 0, err
		}
		all = append(all, *params)
	}
	return s.db.MassInsertCustomCertificateExtensionBatch(ctx, all)
}

func (s *Store) ExportCertificateExtensions(ctx context.Context, query *queryv1.PaginationRequest) ([]*extPB.CustomCertificateExtension, *queryv1.PaginationResponse, error) {
	return paginate.ProtoPaginate(ctx, s.db.Conn(), nil, "custom_certificate_extensions", query, certificateextension.ModelToProto)
}

func convertForImport(proto *extPB.CustomCertificateExtension) (*sqlDB.MassInsertCustomCertificateExtensionBatchParams, error) {
	model, err := certificateextension.ProtoToModel(proto)
	if err != nil {
		return nil, err
	}
	model.CreatedAt = utils.PGXTimestamptz(new(proto.GetCreatedAt().AsTime()))
	return &sqlDB.MassInsertCustomCertificateExtensionBatchParams{
		ID:            model.ID,
		CreatedAt:     model.CreatedAt,
		Oid:           model.Oid,
		Name:          model.Name,
		Description:   model.Description,
		Critical:      model.Critical,
		Required:      model.Required,
		Dynamic:       model.Dynamic,
		ValueEncoding: model.ValueEncoding,
		Value:         model.Value,
	}, nil
}
