package publishers

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "publishers"

var (
	ErrPublisherNotFound      = oopsie.Code(connect.CodeNotFound).Public("publisher not found").In(ServiceName)
	ErrPublisherAlreadyExists = oopsie.Code(connect.CodeAlreadyExists).Public("publisher already exists").In(ServiceName)
	ErrPublisherInvalidData   = oopsie.Code(connect.CodeInvalidArgument).Public("publisher data is invalid").In(ServiceName)
	ErrPublisherUnsupported   = oopsie.Code(connect.CodeFailedPrecondition).Public("publisher does not support this event or CA provider").In(ServiceName)
)
