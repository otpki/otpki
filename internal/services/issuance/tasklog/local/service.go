package local

import (
	"context"
	"errors"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/jackc/pgx/v5"
	tasklogv1 "github.com/otpki/otpki/gen/otpki/common/core/task_log/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/issuance/tasklog"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Service reads the durable task log - middleware records every task's
// lifecycle into the shared database, so history stays queryable here even
// when the queue backend is ephemeral and regardless of which instance type
// produced or ran the task
type Service struct {
	db database.Querier
}

func NewService(db database.Querier) *Service {
	return &Service{db: db}
}

func (s *Service) GetTaskLogList(ctx context.Context, query *queryv1.PaginationRequest) ([]*tasklogv1.TaskLogEntry, *queryv1.PaginationResponse, error) {
	return paginate.ProtoPaginate(ctx, s.db.Conn(), nil, "task_logs", query, modelToProto)
}

func (s *Service) GetTaskQueueInfo(ctx context.Context, queue string) (*tasklogv1.TaskQueueInfo, error) {
	stats, err := s.db.GetTaskLogQueueStats(ctx, queue)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, tasklog.ErrTaskQueueNotFound.Errorf(ctx, "Queue: %s not found", queue)
		}
		return nil, err
	}
	return &tasklogv1.TaskQueueInfo{
		Name:             stats.Queue,
		TotalProcessed:   stats.CompletedCount + stats.ArchivedCount,
		TotalFailed:      stats.ArchivedCount,
		CurrentTaskCount: stats.PendingCount + stats.ActiveCount + stats.ScheduledCount + stats.RetryCount,
		ActiveCount:      stats.ActiveCount,
		ScheduledCount:   stats.ScheduledCount,
		RetryCount:       stats.RetryCount,
		ArchivedCount:    stats.ArchivedCount,
		CompletedCount:   stats.CompletedCount,
	}, nil
}

func (s *Service) GetTaskQueues(ctx context.Context, _ *queryv1.PaginationRequest) ([]string, *queryv1.PaginationResponse, error) {
	queues, err := s.db.ListTaskLogQueues(ctx)
	if err != nil {
		return nil, nil, err
	}
	return queues, &queryv1.PaginationResponse{}, nil
}

func modelToProto(m *sqlDB.TaskLog) (*tasklogv1.TaskLogEntry, error) {
	entry := &tasklogv1.TaskLogEntry{
		Id:         m.ID,
		TaskType:   m.TaskType,
		Queue:      m.Queue,
		State:      tasklogv1.TaskState(m.State),
		Payload:    m.Payload.String,
		Result:     m.Result.String,
		LastErr:    m.LastErr.String,
		Retried:    int64(m.Retried),
		MaxRetries: int64(m.MaxRetries),
	}
	if m.CreatedAt.Valid {
		entry.CreatedAt = timestamppb.New(m.CreatedAt.Time)
	}
	if m.UpdatedAt.Valid {
		entry.UpdatedAt = timestamppb.New(m.UpdatedAt.Time)
	}
	if m.CompletedAt.Valid {
		entry.CompletedAt = timestamppb.New(m.CompletedAt.Time)
	}
	if m.NextRunAt.Valid {
		entry.NextRunAt = timestamppb.New(m.NextRunAt.Time)
	}
	return entry, nil
}
