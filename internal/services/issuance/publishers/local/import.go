package local

import (
	"context"
	"time"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	publisherv1 "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
	"github.com/otpki/otpki/pkg/pgx/utils"
)

func (s *Store) ImportPublishers(ctx context.Context, page []*publisherv1.Publisher, _ bool) (int64, error) {
	all := make([]sqlDB.MassInsertPublisherBatchParams, 0, len(page))
	for _, publisher := range page {
		if err := s.validatePublisher(ctx, publisher); err != nil {
			return 0, err
		}
		params, err := convertForImport(ctx, publisher, s.envCryptoSvc)
		if err != nil {
			return 0, err
		}
		all = append(all, *params)
	}
	return s.db.MassInsertPublisherBatch(ctx, all)
}

func (s *Store) ExportPublishers(ctx context.Context, query *queryv1.PaginationRequest) ([]*publisherv1.Publisher, *queryv1.PaginationResponse, error) {
	return s.GetPublisherList(ctx, query)
}

func convertForImport(ctx context.Context, publisher *publisherv1.Publisher, envCryptoSvc envcrypto.Service) (*sqlDB.MassInsertPublisherBatchParams, error) {
	model, err := publishers.ProtoToModel(publisher)
	if err != nil {
		return nil, err
	}
	if err := envcrypto.EncryptFields(ctx, model, envCryptoSvc, publishers.EncryptedPublisherFields); err != nil {
		return nil, err
	}
	createdAt := time.Now().UTC()
	if publisher.GetCreatedAt() != nil {
		createdAt = publisher.GetCreatedAt().AsTime()
	}
	return &sqlDB.MassInsertPublisherBatchParams{
		ID:            model.ID,
		CreatedAt:     utils.PGXTimestamptz(&createdAt),
		Name:          model.Name,
		Description:   model.Description,
		PublisherType: model.PublisherType,
		ConfigData:    model.ConfigData,
	}, nil
}
