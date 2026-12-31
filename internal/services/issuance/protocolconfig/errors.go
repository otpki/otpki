package protocolconfig

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceProtocolConfig = "pconfig"

var (
	ErrInvalidData   = oopsie.Code(connect.CodeInvalidArgument).Public("Protocol config data invalid").In(ServiceProtocolConfig)
	ErrNotFound      = oopsie.Code(connect.CodeNotFound).Public("Protocol config not found").In(ServiceProtocolConfig)
	ErrAlreadyExists = oopsie.Code(connect.CodeAlreadyExists).Public("Protocol config already exists").In(ServiceProtocolConfig)
)
