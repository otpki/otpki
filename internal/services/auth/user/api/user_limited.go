package api

import (
	"context"

	userPB "github.com/otpki/otpki/gen/otpki/public/auth/user/v1"
	userPBConnect "github.com/otpki/otpki/gen/otpki/public/auth/user/v1/userv1connect"
	"github.com/otpki/otpki/internal/services/auth/user"
)

type ServiceHandlerLimited struct {
	userPBConnect.UnimplementedUserServiceHandler
	userStore user.Store
}

func NewServiceHandlerLimited(userStore user.Store) *ServiceHandlerLimited {
	return &ServiceHandlerLimited{userStore: userStore}
}

func (s *ServiceHandlerLimited) GetCurrentUser(ctx context.Context, _ *userPB.GetCurrentUserRequest) (*userPB.GetCurrentUserResponse, error) {
	userData, err := s.userStore.GetCurrentUser(ctx)
	if err != nil {
		return nil, err
	}
	return &userPB.GetCurrentUserResponse{
		User: userData,
	}, nil
}
