package tasklog

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "tasklog"

var ErrTaskQueueNotFound = oopsie.Code(connect.CodeInvalidArgument).Public("Task queue not found or no tasks yet").In(ServiceName)
