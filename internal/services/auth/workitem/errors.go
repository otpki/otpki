package workitem

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "workitem"

var (
	ErrWorkItemNotFound                = oopsie.Code(connect.CodeNotFound).Public("work item not found").In(ServiceName)
	ErrWorkItemNotPending              = oopsie.Code(connect.CodeFailedPrecondition).Public("work item is not pending").In(ServiceName)
	ErrWorkItemUnauthenticated         = oopsie.Code(connect.CodeUnauthenticated).Public("no authenticated user in context").In(ServiceName)
	ErrWorkItemUnauthorized            = oopsie.Code(connect.CodePermissionDenied).Public("user is not an authorized approver for this work item").In(ServiceName)
	ErrWorkItemAlreadyApproved         = oopsie.Code(connect.CodeAlreadyExists).Public("user has already approved this work item").In(ServiceName)
	ErrWorkItemHandlerNotFound         = oopsie.Code(connect.CodeInternal).Public("no handler registered for resource type").In(ServiceName)
	ErrWorkItemInvalidData             = oopsie.Code(connect.CodeInvalidArgument).Public("work item data is invalid").In(ServiceName)
	ErrWorkItemPendingDataTypeMismatch = oopsie.Code(connect.CodeInvalidArgument).Public("pending data type cannot be changed").In(ServiceName)
)
