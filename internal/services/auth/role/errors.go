package role

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "auth_role"

var (
	ErrRoleNotFound      = oopsie.Code(connect.CodeNotFound).Public("role not found").In(ServiceName)
	ErrRoleAlreadyExists = oopsie.Code(connect.CodeAlreadyExists).Public("role already exists").In(ServiceName)
	ErrRoleInvalidData   = oopsie.Code(connect.CodeInvalidArgument).Public("role data is invalid").In(ServiceName)
	ErrRoleImmutable     = oopsie.Code(connect.CodeFailedPrecondition).Public("system roles are immutable").In(ServiceName)
	ErrRoleManaged       = oopsie.Code(connect.CodeFailedPrecondition).Public("role is managed by an external source and this change is not allowed").In(ServiceName)
)
