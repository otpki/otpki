package api

import (
	"context"

	resourcePB "github.com/otpki/otpki/gen/otpki/public/auth/resource/v1"
	resourcePBConnect "github.com/otpki/otpki/gen/otpki/public/auth/resource/v1/resourcev1connect"
	"github.com/otpki/otpki/internal/services/auth/resource"
)

type ServiceHandler struct {
	resourcePBConnect.UnimplementedResourceServiceHandler
	resourceStore resource.Store
}

func NewServiceHandler(resourceStore resource.Store) *ServiceHandler {
	return &ServiceHandler{resourceStore: resourceStore}
}

func (s *ServiceHandler) GetAllResources(ctx context.Context, _ *resourcePB.GetAllResourcesRequest) (*resourcePB.GetAllResourcesResponse, error) {
	return &resourcePB.GetAllResourcesResponse{Resources: s.resourceStore.GetAllResources(ctx)}, nil
}
