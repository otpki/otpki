package enroller

import (
	"context"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
)

// enrollmentInternalNamespace derives stable IDs for the synthetic role
// attached to a principal while an enrollment executes internally.
var enrollmentInternalNamespace = uuid.Must(uuid.Parse("b7e2f1a4-6c3d-4e8f-9a1b-2c4d5e6f7a8b"))

// enrollmentInternalRole marks the internal permission grant on a principal.
// It is not a persisted role; it only exists in request contexts so audits and
// traces can tell the effective permissions were elevated for enrollment.
var enrollmentInternalRole = &authPB.Role{
	Id:         uuid.NewSHA1(enrollmentInternalNamespace, []byte("role/enrollment-internal")).String(),
	Name:       "enrollment-internal",
	SystemRole: true,
}

// enrollmentInternalPermissions is the transitive permission set an enrollment
// performs on the caller's behalf. resolving and mutating the end entity,
// reading the configured profiles and certificate authority, issuing the
// certificate, and tracking approval work items. Enrollment itself is gated by
// the dedicated END_ENTITY:ENROLL permission, so callers must not need these
// directly.
var enrollmentInternalPermissions = []*authPB.Permission{
	{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_END_ENTITY, ActionType: authPB.Action_ACTION_CREATE},
	{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_END_ENTITY, ActionType: authPB.Action_ACTION_READ},
	{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_END_ENTITY, ActionType: authPB.Action_ACTION_UPDATE},
	{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_END_ENTITY_PROFILE, ActionType: authPB.Action_ACTION_READ},
	{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_CERTIFICATE, ActionType: authPB.Action_ACTION_CREATE},
	{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_CERTIFICATE, ActionType: authPB.Action_ACTION_READ},
	{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_CERTIFICATE_PROFILE, ActionType: authPB.Action_ACTION_READ},
	{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_CERTIFICATE_AUTHORITY, ActionType: authPB.Action_ACTION_READ},
	{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_EXTENDED_KEY_USAGE, ActionType: authPB.Action_ACTION_READ},
	{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_KEY, ActionType: authPB.Action_ACTION_READ},
	{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_KEY_STORAGE_CONFIG, ActionType: authPB.Action_ACTION_READ},
	{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_WORK_ITEM, ActionType: authPB.Action_ACTION_CREATE},
	{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_WORK_ITEM, ActionType: authPB.Action_ACTION_READ},
}

// WithEnrollmentPermissions returns a context whose principal additionally
// carries the internal enrollment permission set. The caller's identity is
// preserved so audit records keep attributing the enrollment to the real user.
func WithEnrollmentPermissions(ctx context.Context) context.Context {
	return authsdk.WithAdditionalPermissions(ctx, enrollmentInternalRole, enrollmentInternalPermissions)
}
