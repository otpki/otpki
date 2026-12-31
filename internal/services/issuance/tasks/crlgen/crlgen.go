package crlgen

import (
	"context"
	"fmt"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki-pkg/oopsie"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	crlPB "github.com/otpki/otpki/gen/otpki/common/core/revocation_list/v1"
	taskPB "github.com/otpki/otpki/gen/otpki/common/core/task/v1"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/tasks"
	"github.com/otpki/otpki/pkg/asynqwrap"
	"github.com/samber/do/v2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

const (
	baseTask  = taskPB.TaskType_TASK_TYPE_CRL_GEN
	deltaTask = taskPB.TaskType_TASK_TYPE_DELTA_CRL_GEN
	noTask    = taskPB.TaskType_TASK_TYPE_UNSPECIFIED
)

func dueTask(ctx context.Context, store certificateauthority.Store, ca *caPB.CertificateAuthority) (taskPB.TaskType, error) {
	basePeriod, deltaPeriod, overlap, err := crlSchedule(ca)
	if err != nil || basePeriod <= 0 {
		return noTask, err
	}
	lists, err := store.GetCurrentRevocationLists(ctx, ca.GetIdUUID())
	if err != nil {
		return noTask, err
	}
	now := helpers.Now()
	deltas := make(map[string]*crlPB.RevocationList)
	hasBase := false
	for _, list := range lists {
		if list.GetIsDelta() {
			deltas[list.GetPartitionIdentifier()] = list
			continue
		}
		hasBase = true
		if refreshDue(list, now, basePeriod, overlap) {
			return baseTask, nil
		}
	}
	if !hasBase {
		return baseTask, nil
	}
	if deltaPeriod > 0 {
		for _, list := range lists {
			if !list.GetIsDelta() && refreshDue(deltas[list.GetPartitionIdentifier()], now, deltaPeriod, overlap) {
				return deltaTask, nil
			}
		}
	}
	return noTask, nil
}

func refreshDue(list *crlPB.RevocationList, now time.Time, validity time.Duration, configuredOverlap *durationpb.Duration) bool {
	nextUpdate := list.GetNextUpdate()
	if nextUpdate == nil {
		return true
	}
	// Keep the refresh window shorter than the list's lifetime.
	lifetime := nextUpdate.AsTime().Sub(list.GetThisUpdate().AsTime())
	if lifetime > 0 {
		validity = min(validity, lifetime)
	}
	overlap := min(10*time.Minute, validity/2)
	if configuredOverlap != nil {
		overlap = max(0, configuredOverlap.AsDuration())
		if overlap >= validity {
			// An existing CRL or a delta CRL can have a shorter lifetime.
			overlap = validity / 2
		}
	}
	return !now.Before(nextUpdate.AsTime().Add(-overlap))
}

func Handler(logger log.Logger, i do.Injector) (func(context.Context, *asynq.Task) error, error) {
	return handler[*taskPB.CrlGenTask](logger, i, baseTask)
}

func DeltaCrlGenHandler(logger log.Logger, i do.Injector) (func(context.Context, *asynq.Task) error, error) {
	return handler[*taskPB.DeltaCrlGenTask](logger, i, deltaTask)
}

func handler[T interface {
	proto.Message
	GetCaId() string
}](logger log.Logger, i do.Injector, kind taskPB.TaskType) (func(context.Context, *asynq.Task) error, error) {
	service, err := do.Invoke[certificateauthority.Service](i)
	if err != nil {
		return nil, err
	}
	store, err := do.Invoke[certificateauthority.Store](i)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, task *asynq.Task) error {
		return tasks.HandleProtoTask(ctx, task, func(ctx context.Context, msg T) error {
			id, err := uuid.Parse(msg.GetCaId())
			if err != nil {
				return tasks.ErrTaskInvalidData.Wrap(ctx, err)
			}
			ca, err := store.GetCertificateAuthority(ctx, id)
			if oopsie.ConnectCodeOf(err) == connect.CodeNotFound {
				return nil
			}
			if err != nil {
				return err
			}
			// Settings or current lists may have changed since the task was queued.
			due, err := dueTask(ctx, store, ca)
			if err != nil || due != kind {
				return err
			}
			lists, err := service.CreateRevocationLists(ctx, id, kind == deltaTask)
			if err != nil {
				return oopsie.In(tasks.ServiceName).Wrapf(ctx, err, "generating CRLs for certificate authority %s", id)
			}
			if _, err := fmt.Fprintf(asynqwrap.TaskResultWriter(ctx, task), "Generated %d revocation lists for %s", len(lists), id); err != nil {
				logger.Error().Err(err).Msg("Failed to write results of task")
			}
			return nil
		})
	}, nil
}
