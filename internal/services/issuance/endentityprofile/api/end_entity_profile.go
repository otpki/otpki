package api

import (
	"context"

	endEntityProfilePB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity_profile/v1"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile"
)

type ServiceHandler struct {
	*ServiceHandlerLimited
}

func NewServiceHandler(eeProfStore endentityprofile.Store) *ServiceHandler {
	return &ServiceHandler{ServiceHandlerLimited: NewServiceHandlerLimited(eeProfStore)}
}

func (s *ServiceHandler) CreateEndEntityProfile(ctx context.Context, req *endEntityProfilePB.CreateEndEntityProfileRequest) (*endEntityProfilePB.CreateEndEntityProfileResponse, error) {
	id, err := s.eeProfStore.CreateEndEntityProfile(ctx, req.Profile)
	if err != nil {
		return nil, err
	}
	return &endEntityProfilePB.CreateEndEntityProfileResponse{Id: id.String()}, nil
}

func (s *ServiceHandler) UpdateEndEntityProfile(ctx context.Context, req *endEntityProfilePB.UpdateEndEntityProfileRequest) (*endEntityProfilePB.UpdateEndEntityProfileResponse, error) {
	err := s.eeProfStore.UpdateEndEntityProfile(ctx, req.Profile, req.UpdateMask)
	if err != nil {
		return nil, err
	}
	return &endEntityProfilePB.UpdateEndEntityProfileResponse{}, nil
}

func (s *ServiceHandler) DeleteEndEntityProfile(ctx context.Context, req *endEntityProfilePB.DeleteEndEntityProfileRequest) (*endEntityProfilePB.DeleteEndEntityProfileResponse, error) {
	err := s.eeProfStore.DeleteEndEntityProfile(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &endEntityProfilePB.DeleteEndEntityProfileResponse{}, nil
}
