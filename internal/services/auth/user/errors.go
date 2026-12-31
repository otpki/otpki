package user

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "auth_user"

var (
	ErrUserNotFound      = oopsie.Code(connect.CodeNotFound).Public("user not found").In(ServiceName)
	ErrUserAlreadyExists = oopsie.Code(connect.CodeAlreadyExists).Public("user already exists").In(ServiceName)
	ErrUserInvalidData   = oopsie.Code(connect.CodeInvalidArgument).Public("user data is invalid").In(ServiceName)
)
