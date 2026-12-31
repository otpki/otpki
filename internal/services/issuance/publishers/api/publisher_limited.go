package api

import (
	"context"

	publisherPB "github.com/otpki/otpki/gen/otpki/public/issuance/publisher/v1"
	publisherPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/publisher/v1/publisherv1connect"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
)

type ServiceHandlerLimited struct {
	publisherPBConnect.UnimplementedPublisherServiceHandler
	publisherStore publishers.Store
}

func NewServiceHandlerLimited(publisherStore publishers.Store) *ServiceHandlerLimited {
	return &ServiceHandlerLimited{publisherStore: publisherStore}
}

func (s *ServiceHandlerLimited) GetPublisherList(ctx context.Context, req *publisherPB.GetPublisherListRequest) (*publisherPB.GetPublisherListResponse, error) {
	data, metadata, err := s.publisherStore.GetPublisherList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	return &publisherPB.GetPublisherListResponse{Data: data, Pagination: metadata}, nil
}
