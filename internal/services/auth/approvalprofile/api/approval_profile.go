package api

import (
	"context"

	apPB "github.com/otpki/otpki/gen/otpki/public/auth/approval_profile/v1"
	"github.com/otpki/otpki/internal/services/auth/approvalprofile"
)

type ServiceHandler struct {
	*ServiceHandlerLimited
}

func NewServiceHandler(store approvalprofile.Store) *ServiceHandler {
	return &ServiceHandler{ServiceHandlerLimited: NewServiceHandlerLimited(store)}
}

func (s *ServiceHandler) CreateApprovalProfile(ctx context.Context, req *apPB.CreateApprovalProfileRequest) (*apPB.CreateApprovalProfileResponse, error) {
	id, err := s.approvalProfileStore.CreateApprovalProfile(ctx, req.ApprovalProfile)
	if err != nil {
		return nil, err
	}
	return &apPB.CreateApprovalProfileResponse{Id: id.String()}, nil
}

func (s *ServiceHandler) UpdateApprovalProfile(ctx context.Context, req *apPB.UpdateApprovalProfileRequest) (*apPB.UpdateApprovalProfileResponse, error) {
	if err := s.approvalProfileStore.UpdateApprovalProfile(ctx, req.ApprovalProfile, req.UpdateMask); err != nil {
		return nil, err
	}
	return &apPB.UpdateApprovalProfileResponse{}, nil
}

func (s *ServiceHandler) DeleteApprovalProfile(ctx context.Context, req *apPB.DeleteApprovalProfileRequest) (*apPB.DeleteApprovalProfileResponse, error) {
	if err := s.approvalProfileStore.DeleteApprovalProfile(ctx, req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &apPB.DeleteApprovalProfileResponse{}, nil
}

func (s *ServiceHandler) GetApprovalProfileList(ctx context.Context, req *apPB.GetApprovalProfileListRequest) (*apPB.GetApprovalProfileListResponse, error) {
	data, meta, err := s.approvalProfileStore.GetApprovalProfileList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	return &apPB.GetApprovalProfileListResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}
