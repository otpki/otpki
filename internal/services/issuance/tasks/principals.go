package tasks

import (
	"context"

	"github.com/hibiken/asynq"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/pkg/sdk/auth"
)

// ServicePrincipal is the baseline robot identity the task-worker middleware
// applies to every task. It carries no permissions, so task types that are not
// wrapped with WithServicePrincipal fail authorization checks closed instead
// of running as a privileged identity.
var ServicePrincipal = auth.NewServicePrincipal("task-worker")

// CRLGenServicePrincipal backs the CRL and delta-CRL generation tasks, which
// read certificate authority and revoked certificate state, resolve signing
// keys, and persist new revocation lists.
var CRLGenServicePrincipal = auth.NewServicePrincipal("task-crl-gen",
	auth.Allow(authPB.Resource_RESOURCE_CERTIFICATE_AUTHORITY,
		authPB.Action_ACTION_READ,
		authPB.Action_ACTION_UPDATE,
		authPB.Action_ACTION_REVOKE,
	),
	auth.Allow(authPB.Resource_RESOURCE_CERTIFICATE, authPB.Action_ACTION_READ),
	auth.Allow(authPB.Resource_RESOURCE_CERTIFICATE_PROFILE, authPB.Action_ACTION_READ),
	auth.Allow(authPB.Resource_RESOURCE_KEY, authPB.Action_ACTION_READ),
	auth.Allow(authPB.Resource_RESOURCE_KEY_STORAGE_CONFIG, authPB.Action_ACTION_READ),
)

// PublishServicePrincipal backs the publish task, which resolves the target
// certificate authority and any publisher key material (e.g. SCP credentials)
// before executing the publisher.
var PublishServicePrincipal = auth.NewServicePrincipal("task-publish",
	auth.Allow(authPB.Resource_RESOURCE_CERTIFICATE_AUTHORITY, authPB.Action_ACTION_READ),
	auth.Allow(authPB.Resource_RESOURCE_KEY, authPB.Action_ACTION_READ),
	auth.Allow(authPB.Resource_RESOURCE_KEY_STORAGE_CONFIG, authPB.Action_ACTION_READ),
)

// WithServicePrincipal runs a task handler under the given principal so the
// handler's internal calls are attributed to and authorized as that identity
// instead of the permissionless baseline task worker.
func WithServicePrincipal(principal *auth.UserPrincipal, handler func(context.Context, *asynq.Task) error) func(context.Context, *asynq.Task) error {
	return func(ctx context.Context, task *asynq.Task) error {
		return handler(auth.OverrideUserPrincipal(ctx, principal), task)
	}
}

// PasswordExpireServicePrincipal can inspect the profiles that enable expiry.
var PasswordExpireServicePrincipal = auth.NewServicePrincipal("task-password-expire",
	auth.Allow(authPB.Resource_RESOURCE_END_ENTITY_PROFILE, authPB.Action_ACTION_READ),
)
