package api

import (
	"context"

	rolePB "github.com/otpki/otpki/gen/otpki/public/auth/role/v1"
	"github.com/otpki/otpki/internal/services/auth/role"
)

type ServiceHandler struct {
	*ServiceHandlerLimited
}

func NewServiceHandler(roleStore role.Store) *ServiceHandler {
	return &ServiceHandler{ServiceHandlerLimited: NewServiceHandlerLimited(roleStore)}
}

func (s *ServiceHandler) CreateRole(ctx context.Context, req *rolePB.CreateRoleRequest) (*rolePB.CreateRoleResponse, error) {
	id, err := s.roleStore.CreateRole(ctx, req.Role)
	if err != nil {
		return nil, err
	}
	return &rolePB.CreateRoleResponse{Id: id.String()}, nil
}

func (s *ServiceHandler) GetRole(ctx context.Context, req *rolePB.GetRoleRequest) (*rolePB.GetRoleResponse, error) {
	data, err := s.roleStore.GetRole(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &rolePB.GetRoleResponse{Role: data}, nil
}

func (s *ServiceHandler) GetManyRoles(ctx context.Context, req *rolePB.GetManyRolesRequest) (*rolePB.GetManyRolesResponse, error) {
	data, err := s.roleStore.GetManyRoles(ctx, req.GetIdsUUID())
	if err != nil {
		return nil, err
	}
	return &rolePB.GetManyRolesResponse{Roles: data}, nil
}

func (s *ServiceHandler) GetManyRolesByNames(ctx context.Context, req *rolePB.GetManyRolesByNamesRequest) (*rolePB.GetManyRolesByNamesResponse, error) {
	data, err := s.roleStore.GetManyRolesByNames(ctx, req.Names)
	if err != nil {
		return nil, err
	}
	return &rolePB.GetManyRolesByNamesResponse{Roles: data}, nil
}

func (s *ServiceHandler) CreateOrGetManyRolesByNames(ctx context.Context, req *rolePB.CreateOrGetManyRolesByNamesRequest) (*rolePB.CreateOrGetManyRolesByNamesResponse, error) {
	data, err := s.roleStore.CreateOrGetManyRolesByNames(ctx, req.Names)
	if err != nil {
		return nil, err
	}
	return &rolePB.CreateOrGetManyRolesByNamesResponse{Roles: data}, nil
}

func (s *ServiceHandler) UpdateRole(ctx context.Context, req *rolePB.UpdateRoleRequest) (*rolePB.UpdateRoleResponse, error) {
	if err := s.roleStore.UpdateRole(ctx, req.Role, req.UpdateMask); err != nil {
		return nil, err
	}
	return &rolePB.UpdateRoleResponse{}, nil
}

func (s *ServiceHandler) DeleteRole(ctx context.Context, req *rolePB.DeleteRoleRequest) (*rolePB.DeleteRoleResponse, error) {
	if err := s.roleStore.DeleteRole(ctx, req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &rolePB.DeleteRoleResponse{}, nil
}

func (s *ServiceHandler) GetRoleList(ctx context.Context, req *rolePB.GetRoleListRequest) (*rolePB.GetRoleListResponse, error) {
	data, meta, err := s.roleStore.GetRoleList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	return &rolePB.GetRoleListResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}

func (s *ServiceHandler) SetRolePermissions(ctx context.Context, req *rolePB.SetRolePermissionsRequest) (*rolePB.SetRolePermissionsResponse, error) {
	if err := s.roleStore.SetRolePermissions(ctx, req.Permissions, req.GetRoleIdUUID()); err != nil {
		return nil, err
	}
	return &rolePB.SetRolePermissionsResponse{}, nil
}
