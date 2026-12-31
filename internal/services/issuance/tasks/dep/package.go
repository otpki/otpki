package dep

import (
	"context"

	"github.com/hibiken/asynq"
	"github.com/otpki/otpki-pkg/log"
	taskv1 "github.com/otpki/otpki/gen/otpki/common/core/task/v1"
	"github.com/otpki/otpki/internal/container/dep/tasks"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile"
	issuancetasks "github.com/otpki/otpki/internal/services/issuance/tasks"
	"github.com/otpki/otpki/internal/services/issuance/tasks/crlgen"
	"github.com/otpki/otpki/internal/services/issuance/tasks/publish"
	"github.com/otpki/otpki/internal/services/issuance/tasks/pwexpire"
	"github.com/otpki/otpki/pkg/asynqwrap"
	"github.com/otpki/otpki/pkg/config"
	"github.com/samber/do/v2"
)

var Package = do.Package(
	invokeWorker,
)

func invokeWorker(i do.Injector) {
	logger := do.MustInvoke[log.Logger](i)
	do.MustInvoke[*tasks.Lifecycle](i)
	server := do.MustInvoke[asynqwrap.Server](i)
	mux := do.MustInvoke[*asynq.ServeMux](i)

	crlGenHandler, err := crlgen.Handler(logger.With().Str("task", "crl-gen").Logger(), i)
	if err != nil {
		panic("could not create crl-gen task handler: " + err.Error())
	}
	mux.HandleFunc(taskv1.TaskType_TASK_TYPE_CRL_GEN.String(), issuancetasks.WithServicePrincipal(issuancetasks.CRLGenServicePrincipal, crlGenHandler))

	deltaCrlGenHandler, err := crlgen.DeltaCrlGenHandler(logger.With().Str("task", "delta-crl-gen").Logger(), i)
	if err != nil {
		panic("could not create delta-crl-gen task handler: " + err.Error())
	}
	mux.HandleFunc(taskv1.TaskType_TASK_TYPE_DELTA_CRL_GEN.String(), issuancetasks.WithServicePrincipal(issuancetasks.CRLGenServicePrincipal, deltaCrlGenHandler))

	publishHandler, err := publish.Handler(logger.With().Str("task", "publish").Logger(), i)
	if err != nil {
		panic("could not create publish task handler: " + err.Error())
	}
	mux.HandleFunc(taskv1.TaskType_TASK_TYPE_PUBLISH.String(), issuancetasks.WithServicePrincipal(issuancetasks.PublishServicePrincipal, publishHandler))

	userPwExpireHandler, err := pwexpire.UserPasswordExpireHandler(logger.With().Str("task", "user-password-expire").Logger(), i)
	if err != nil {
		panic("could not create user-password-expire task handler: " + err.Error())
	}
	// the task needs permission to read profiles before deciding whether to run
	mux.HandleFunc(taskv1.TaskType_TASK_TYPE_USER_PASSWORD_EXPIRE.String(), issuancetasks.WithServicePrincipal(issuancetasks.PasswordExpireServicePrincipal, userPwExpireHandler))

	ctx := do.MustInvoke[context.Context](i)
	conf := do.MustInvoke[config.Config](i)
	taskClient := do.MustInvoke[asynqwrap.Client](i)
	taskInspector := do.MustInvoke[asynqwrap.Inspector](i)
	profiles := do.MustInvoke[endentityprofile.Store](i)
	register := func(ctx context.Context) error {
		return pwexpire.RegisterRecurringTask(ctx, taskClient, taskInspector, issuancetasks.IssuanceQueue, conf.Tasks.UserPasswordExpireInterval, profiles)
	}
	schedules := do.MustInvoke[*tasks.RecurringSchedules](i)
	schedules.Register("user-password-expire", register)
	authorities := do.MustInvoke[certificateauthority.Store](i)
	schedules.Register("crl-generation", func(ctx context.Context) error {
		return crlgen.EnqueueDue(ctx, taskClient, authorities)
	})

	if err := register(ctx); err != nil {
		panic(err)
	}

	if err := server.Start(mux); err != nil {
		panic(err)
	}
}
