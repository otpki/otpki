package api

import (
	"context"

	taskLogPB "github.com/otpki/otpki/gen/otpki/public/issuance/task_log/v1"
	taskLogPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/task_log/v1/task_logv1connect"
	"github.com/otpki/otpki/internal/services/issuance/tasklog"
)

type ServiceHandler struct {
	taskLogPBConnect.UnimplementedTaskLogServiceHandler
	taskLogService tasklog.Service
}

func NewServiceHandler(taskLogService tasklog.Service) *ServiceHandler {
	return &ServiceHandler{taskLogService: taskLogService}
}

func (s *ServiceHandler) GetTaskLogList(ctx context.Context, req *taskLogPB.GetTaskLogListRequest) (*taskLogPB.GetTaskLogListResponse, error) {
	data, meta, err := s.taskLogService.GetTaskLogList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	return &taskLogPB.GetTaskLogListResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}

func (s *ServiceHandler) GetTaskQueues(ctx context.Context, req *taskLogPB.GetTaskQueuesRequest) (*taskLogPB.GetTaskQueuesResponse, error) {
	data, meta, err := s.taskLogService.GetTaskQueues(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	return &taskLogPB.GetTaskQueuesResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}

func (s *ServiceHandler) GetTaskQueueInfo(ctx context.Context, req *taskLogPB.GetTaskQueueInfoRequest) (*taskLogPB.GetTaskQueueInfoResponse, error) {
	data, err := s.taskLogService.GetTaskQueueInfo(ctx, req.Queue)
	if err != nil {
		return nil, err
	}
	return &taskLogPB.GetTaskQueueInfoResponse{
		Info: data,
	}, nil
}
