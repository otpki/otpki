package endentityprofile

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "endentityprofile"

var (
	ErrEndEntityProfileNotFound      = oopsie.Code(connect.CodeNotFound).Public("end entity profile not found").In(ServiceName)
	ErrEndEntityProfileAlreadyExists = oopsie.Code(connect.CodeAlreadyExists).Public("end entity profile already exists").In(ServiceName)
	ErrEndEntityProfileInvalidData   = oopsie.Code(connect.CodeInvalidArgument).Public("end entity profile data is invalid").In(ServiceName)
	ErrEndEntityProfileSystemManaged = oopsie.Code(connect.CodeFailedPrecondition).Public("end entity profile is system-managed").In(ServiceName)
)
