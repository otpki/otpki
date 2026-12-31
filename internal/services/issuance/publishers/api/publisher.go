package api

import (
	"context"

	publisherPB "github.com/otpki/otpki/gen/otpki/public/issuance/publisher/v1"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
)

type ServiceHandler struct {
	*ServiceHandlerLimited
	publisherService publishers.Service
	registry         publishers.Registry
}

func NewServiceHandler(publisherStore publishers.Store, publisherService publishers.Service, registry publishers.Registry) *ServiceHandler {
	return &ServiceHandler{
		ServiceHandlerLimited: NewServiceHandlerLimited(publisherStore),
		publisherService:      publisherService,
		registry:              registry,
	}
}

func (s *ServiceHandler) GetPublisher(ctx context.Context, req *publisherPB.GetPublisherRequest) (*publisherPB.GetPublisherResponse, error) {
	publisher, err := s.publisherStore.GetPublisher(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &publisherPB.GetPublisherResponse{Publisher: publisher}, nil
}

func (s *ServiceHandler) CreatePublisher(ctx context.Context, req *publisherPB.CreatePublisherRequest) (*publisherPB.CreatePublisherResponse, error) {
	id, err := s.publisherStore.CreatePublisher(ctx, req.Publisher)
	if err != nil {
		return nil, err
	}
	return &publisherPB.CreatePublisherResponse{Id: id.String()}, nil
}

func (s *ServiceHandler) UpdatePublisher(ctx context.Context, req *publisherPB.UpdatePublisherRequest) (*publisherPB.UpdatePublisherResponse, error) {
	if err := s.publisherStore.UpdatePublisher(ctx, req.Publisher, req.UpdateMask); err != nil {
		return nil, err
	}
	return &publisherPB.UpdatePublisherResponse{}, nil
}

func (s *ServiceHandler) DeletePublisher(ctx context.Context, req *publisherPB.DeletePublisherRequest) (*publisherPB.DeletePublisherResponse, error) {
	if err := s.publisherStore.DeletePublisher(ctx, req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &publisherPB.DeletePublisherResponse{}, nil
}

func (s *ServiceHandler) TestPublisherConnection(ctx context.Context, req *publisherPB.TestPublisherConnectionRequest) (*publisherPB.TestPublisherConnectionResponse, error) {
	if err := s.publisherService.TestPublisherConnection(ctx, req.GetPublisher()); err != nil {
		return nil, err
	}
	return &publisherPB.TestPublisherConnectionResponse{}, nil
}

func (s *ServiceHandler) TestPublisherPublish(ctx context.Context, req *publisherPB.TestPublisherPublishRequest) (*publisherPB.TestPublisherPublishResponse, error) {
	if err := s.publisherService.TestPublisherPublish(ctx, req.GetPublisher(), req.GetTriggerEvent()); err != nil {
		return nil, err
	}
	return &publisherPB.TestPublisherPublishResponse{}, nil
}
