package pwexpire

import (
	"context"
	"fmt"
	"time"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki-pkg/oopsie"
	taskPB "github.com/otpki/otpki/gen/otpki/common/core/task/v1"
	"github.com/otpki/otpki/internal/services/issuance/endentity"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile"
	"github.com/otpki/otpki/internal/services/issuance/tasks"
	"github.com/otpki/otpki/pkg/asynqwrap"
	"github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/samber/do/v2"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/durationpb"
)

// recurringTaskKey identifies the singleton user password expire task so that
// repeated registrations converge on a single scheduled task.
const recurringTaskKey = "user-password-expire"

// UserPasswordExpireHandler returns a task handler that sets NEW end entities
// to GENERATED when they have not enrolled within their end entity profile's
// password_expiration window since they were last edited.
func UserPasswordExpireHandler(logger log.Logger, injector do.Injector) (func(context.Context, *asynq.Task) error, error) {
	eeStore, err := do.Invoke[endentity.Store](injector)
	if err != nil {
		return nil, oopsie.In(tasks.ServiceName).Wrapf(context.Background(), err, "resolving end entity store for user password expire task")
	}
	profiles, err := do.Invoke[endentityprofile.Store](injector)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, taskMsg *asynq.Task) error {
		return tasks.HandleProtoTask(ctx, taskMsg, func(ctx context.Context, _ *taskPB.UserPasswordExpireTask) error {
			// recheck each run so profile changes take effect without a restart
			enabled, err := expirationEnabled(ctx, profiles)
			if err != nil {
				return err
			}
			if !enabled {
				return nil
			}
			expired, err := eeStore.ExpireEndEntityPasswords(ctx)
			res := fmt.Sprintf("expired %d end entity passwords", len(expired))
			if len(expired) > 0 {
				logger.Info().Ctx(ctx).Strs("end_entity_ids", uuidStrings(expired)).Msg(res)
			} else {
				logger.Debug().Ctx(ctx).Msg(res)
			}
			if _, werr := asynqwrap.TaskResultWriter(ctx, taskMsg).Write([]byte(res)); werr != nil {
				logger.Error().Err(werr).Msg("Failed to write results of task")
			}
			return err
		})
	}, nil
}

// RegisterRecurringTask checks whether password expiry is enabled and due.
// disabled jobs keep their last run time but have no waiting task.
func RegisterRecurringTask(ctx context.Context, client asynqwrap.Client, inspector asynqwrap.Inspector, queue string, interval time.Duration, profiles endentityprofile.Store) error {
	ctx = auth.OverrideUserPrincipal(ctx, tasks.PasswordExpireServicePrincipal)
	enabled := false
	if interval > 0 {
		var err error
		enabled, err = expirationEnabled(ctx, profiles)
		if err != nil {
			return err
		}
	}
	if interval < time.Minute {
		interval = time.Minute
	}
	raw, err := protojson.Marshal(&taskPB.UserPasswordExpireTask{})
	if err != nil {
		return oopsie.In(tasks.ServiceName).Wrapf(ctx, err, "marshaling user password expire task")
	}
	task := asynq.NewTask(taskPB.TaskType_TASK_TYPE_USER_PASSWORD_EXPIRE.String(), raw)
	_, err = asynqwrap.ReconcileRecurringTask(ctx, client, inspector, asynqwrap.RecurringTaskSpec[string]{
		Key:      recurringTaskKey,
		Task:     task,
		Interval: interval,
		// starting the app should not trigger an immediate expiration scan
		StartAfterInterval: true,
		Queue:              queue,
	}, enabled)
	return err
}

func uuidStrings(ids []uuid.UUID) []string {
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = id.String()
	}
	return strs
}

func expirationEnabled(ctx context.Context, profiles endentityprofile.Store) (bool, error) {
	// one matching profile is enough, no need to load or count them all
	rows, _, err := profiles.GetEndEntityProfileList(ctx, &queryPB.PaginationRequest{
		PageSize: 1, WithoutCount: true,
		Filters: []*queryPB.Filter{{
			Column: "password_expiration", Operator: queryPB.FilterOperator_FILTER_OPERATOR_GREATER_THAN,
			Values: []*queryPB.FilterValue{{DurationValue: durationpb.New(0)}},
		}},
	})
	return len(rows) > 0, err
}
