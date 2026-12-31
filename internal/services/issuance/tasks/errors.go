package tasks

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "issuance.tasks"

var ErrTaskInvalidData = oopsie.Code(connect.CodeInvalidArgument).Public("task data is invalid").In(ServiceName)
