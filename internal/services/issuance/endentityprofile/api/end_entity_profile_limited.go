package api

import (
	"context"

	endEntityProfilePB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity_profile/v1"
	endEntityProfilePBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity_profile/v1/end_entity_profilev1connect"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile"
)

type ServiceHandlerLimited struct {
	endEntityProfilePBConnect.UnimplementedEndEntityProfileServiceHandler
	eeProfStore endentityprofile.Store
}

func NewServiceHandlerLimited(eeProfStore endentityprofile.Store) *ServiceHandlerLimited {
	return &ServiceHandlerLimited{eeProfStore: eeProfStore}
}

func (s *ServiceHandlerLimited) GetEndEntityProfile(ctx context.Context, req *endEntityProfilePB.GetEndEntityProfileRequest) (*endEntityProfilePB.GetEndEntityProfileResponse, error) {
	prof, err := s.eeProfStore.GetEndEntityProfile(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &endEntityProfilePB.GetEndEntityProfileResponse{Profile: prof}, nil
}

func (s *ServiceHandlerLimited) GetEndEntityProfileList(ctx context.Context, req *endEntityProfilePB.GetEndEntityProfileListRequest) (*endEntityProfilePB.GetEndEntityProfileListResponse, error) {
	data, meta, err := s.eeProfStore.GetEndEntityProfileList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}

	return &endEntityProfilePB.GetEndEntityProfileListResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}
