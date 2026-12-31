package api

import (
	"context"

	rolePB "github.com/otpki/otpki/gen/otpki/public/auth/role/v1"
	rolePBConnect "github.com/otpki/otpki/gen/otpki/public/auth/role/v1/rolev1connect"
	"github.com/otpki/otpki/internal/services/auth/role"
)

type ServiceHandlerLimited struct {
	rolePBConnect.UnimplementedRoleServiceHandler
	roleStore role.Store
}

func NewServiceHandlerLimited(roleStore role.Store) *ServiceHandlerLimited {
	return &ServiceHandlerLimited{roleStore: roleStore}
}

func (s *ServiceHandlerLimited) GetRolePermissions(ctx context.Context, req *rolePB.GetRolePermissionsRequest) (*rolePB.GetRolePermissionsResponse, error) {
	data, err := s.roleStore.GetRolePermissions(ctx, req.GetRoleIdUUID())
	if err != nil {
		return nil, err
	}
	return &rolePB.GetRolePermissionsResponse{Permissions: data}, nil
}
