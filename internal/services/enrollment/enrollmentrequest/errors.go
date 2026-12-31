package enrollmentrequest

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "enrollmentrequest"

var (
	ErrEnrollmentRequestNotFound    = oopsie.Code(connect.CodeNotFound).Public("enrollment request not found").In(ServiceName)
	ErrEnrollmentRequestInvalidData = oopsie.Code(connect.CodeInvalidArgument).Public("enrollment request data is invalid").In(ServiceName)
	ErrEnrollmentRequestStore       = oopsie.In(ServiceName)
)
