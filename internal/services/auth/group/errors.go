package group

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "auth_group"

var (
	ErrGroupNotFound      = oopsie.Code(connect.CodeNotFound).Public("group not found").In(ServiceName)
	ErrGroupAlreadyExists = oopsie.Code(connect.CodeAlreadyExists).Public("group already exists").In(ServiceName)
	ErrGroupInvalidData   = oopsie.Code(connect.CodeInvalidArgument).Public("group data is invalid").In(ServiceName)
)
