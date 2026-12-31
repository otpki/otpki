package api

import (
	"context"

	workItemPB "github.com/otpki/otpki/gen/otpki/public/auth/work_item/v1"
	workItemPBConnect "github.com/otpki/otpki/gen/otpki/public/auth/work_item/v1/work_itemv1connect"
	"github.com/otpki/otpki/internal/services/auth/workitem"
)

type ServiceHandlerLimited struct {
	workItemPBConnect.UnimplementedWorkItemServiceHandler
	workItemStore workitem.Store
}

func NewServiceHandlerLimited(workItemStore workitem.Store) *ServiceHandlerLimited {
	return &ServiceHandlerLimited{workItemStore: workItemStore}
}

func (s *ServiceHandlerLimited) GetWorkItem(ctx context.Context, req *workItemPB.GetWorkItemRequest) (*workItemPB.GetWorkItemResponse, error) {
	data, err := s.workItemStore.GetWorkItem(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &workItemPB.GetWorkItemResponse{WorkItem: data}, nil
}

func (s *ServiceHandlerLimited) GetWorkItemList(ctx context.Context, req *workItemPB.GetWorkItemListRequest) (*workItemPB.GetWorkItemListResponse, error) {
	data, meta, err := s.workItemStore.GetWorkItemList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	return &workItemPB.GetWorkItemListResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}

func (s *ServiceHandlerLimited) UpdateWorkItemPendingData(ctx context.Context, req *workItemPB.UpdateWorkItemPendingDataRequest) (*workItemPB.UpdateWorkItemPendingDataResponse, error) {
	wi, err := s.workItemStore.UpdateWorkItemPendingData(ctx, req.GetIdUUID(), req.PendingData)
	if err != nil {
		return nil, err
	}
	return &workItemPB.UpdateWorkItemPendingDataResponse{WorkItem: wi}, nil
}

func (s *ServiceHandlerLimited) ApproveWorkItem(ctx context.Context, req *workItemPB.ApproveWorkItemRequest) (*workItemPB.ApproveWorkItemResponse, error) {
	if err := s.workItemStore.ApproveWorkItem(ctx, req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &workItemPB.ApproveWorkItemResponse{}, nil
}

func (s *ServiceHandlerLimited) RejectWorkItem(ctx context.Context, req *workItemPB.RejectWorkItemRequest) (*workItemPB.RejectWorkItemResponse, error) {
	if err := s.workItemStore.RejectWorkItem(ctx, req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &workItemPB.RejectWorkItemResponse{}, nil
}

func (s *ServiceHandlerLimited) IsCurrentUserValidApprover(ctx context.Context, req *workItemPB.IsCurrentUserValidApproverRequest) (*workItemPB.IsCurrentUserValidApproverResponse, error) {
	valid, err := s.workItemStore.IsCurrentUserValidApprover(ctx, req.GetApprovalProfileIdUUID())
	if err != nil {
		return nil, err
	}
	return &workItemPB.IsCurrentUserValidApproverResponse{IsValid: valid}, nil
}
