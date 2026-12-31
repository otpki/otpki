package container

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "sdk_bootstrap"

var (
	ErrValkeyDisabled      = oopsie.Code(connect.CodeFailedPrecondition).Public("Valkey is disabled").In(ServiceName)
	ErrValkeyConfigInvalid = oopsie.Code(connect.CodeInvalidArgument).Public("Valkey configuration is invalid").In(ServiceName)
	ErrValkeyUnavailable   = oopsie.Code(connect.CodeUnavailable).Public("Valkey is unavailable").In(ServiceName)
)
