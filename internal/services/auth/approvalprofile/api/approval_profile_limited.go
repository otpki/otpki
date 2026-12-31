package api

import (
	"context"

	apPB "github.com/otpki/otpki/gen/otpki/public/auth/approval_profile/v1"
	apPBConnect "github.com/otpki/otpki/gen/otpki/public/auth/approval_profile/v1/approval_profilev1connect"
	"github.com/otpki/otpki/internal/services/auth/approvalprofile"
)

type ServiceHandlerLimited struct {
	apPBConnect.UnimplementedApprovalProfileServiceHandler
	approvalProfileStore approvalprofile.Store
}

func NewServiceHandlerLimited(store approvalprofile.Store) *ServiceHandlerLimited {
	return &ServiceHandlerLimited{approvalProfileStore: store}
}

func (s *ServiceHandlerLimited) GetApprovalProfile(ctx context.Context, req *apPB.GetApprovalProfileRequest) (*apPB.GetApprovalProfileResponse, error) {
	data, err := s.approvalProfileStore.GetApprovalProfile(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &apPB.GetApprovalProfileResponse{ApprovalProfile: data}, nil
}
