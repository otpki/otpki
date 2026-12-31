package api

import (
	"context"

	groupPB "github.com/otpki/otpki/gen/otpki/public/auth/group/v1"
	groupPBConnect "github.com/otpki/otpki/gen/otpki/public/auth/group/v1/groupv1connect"
	"github.com/otpki/otpki/internal/services/auth/group"
)

type ServiceHandler struct {
	groupPBConnect.UnimplementedGroupServiceHandler
	groupStore group.Store
}

func NewServiceHandler(groupStore group.Store) *ServiceHandler {
	return &ServiceHandler{groupStore: groupStore}
}

func (s *ServiceHandler) CreateGroup(ctx context.Context, req *groupPB.CreateGroupRequest) (*groupPB.CreateGroupResponse, error) {
	id, err := s.groupStore.CreateGroup(ctx, req.Group)
	if err != nil {
		return nil, err
	}
	return &groupPB.CreateGroupResponse{Id: id.String()}, nil
}

func (s *ServiceHandler) GetGroup(ctx context.Context, req *groupPB.GetGroupRequest) (*groupPB.GetGroupResponse, error) {
	data, err := s.groupStore.GetGroup(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &groupPB.GetGroupResponse{Group: data}, nil
}

func (s *ServiceHandler) GetManyGroups(ctx context.Context, req *groupPB.GetManyGroupsRequest) (*groupPB.GetManyGroupsResponse, error) {
	data, err := s.groupStore.GetManyGroups(ctx, req.GetIdsUUID())
	if err != nil {
		return nil, err
	}
	return &groupPB.GetManyGroupsResponse{Groups: data}, nil
}

func (s *ServiceHandler) UpdateGroup(ctx context.Context, req *groupPB.UpdateGroupRequest) (*groupPB.UpdateGroupResponse, error) {
	if err := s.groupStore.UpdateGroup(ctx, req.Group, req.UpdateMask); err != nil {
		return nil, err
	}
	return &groupPB.UpdateGroupResponse{}, nil
}

func (s *ServiceHandler) DeleteGroup(ctx context.Context, req *groupPB.DeleteGroupRequest) (*groupPB.DeleteGroupResponse, error) {
	if err := s.groupStore.DeleteGroup(ctx, req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &groupPB.DeleteGroupResponse{}, nil
}

func (s *ServiceHandler) GetGroupList(ctx context.Context, req *groupPB.GetGroupListRequest) (*groupPB.GetGroupListResponse, error) {
	data, meta, err := s.groupStore.GetGroupList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	return &groupPB.GetGroupListResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}
