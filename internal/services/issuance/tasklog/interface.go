package tasklog

import (
	"context"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	tasklogv1 "github.com/otpki/otpki/gen/otpki/common/core/task_log/v1"
)

type Service interface {
	// @auth:resource=RESOURCE_TASKLOG,action=ACTION_READ,list_id=id
	GetTaskLogList(ctx context.Context, query *queryv1.PaginationRequest) ([]*tasklogv1.TaskLogEntry, *queryv1.PaginationResponse, error)
	// @auth:resource=RESOURCE_TASKLOG,action=ACTION_READ,list_id=id
	GetTaskQueues(ctx context.Context, query *queryv1.PaginationRequest) ([]string, *queryv1.PaginationResponse, error)
	// @auth:resource=RESOURCE_TASKLOG,action=ACTION_READ
	GetTaskQueueInfo(ctx context.Context, queue string) (*tasklogv1.TaskQueueInfo, error)
}
