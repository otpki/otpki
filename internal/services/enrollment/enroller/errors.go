package enroller

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
	"github.com/otpki/otpki/internal/services/issuance/endentity"
)

const ServiceName = "enroller"

var (
	ErrEnrollmentInvalidData         = oopsie.Code(connect.CodeInvalidArgument).Public("enrollment data is invalid").In(ServiceName)
	ErrEnrollmentInvalidState        = oopsie.Code(connect.CodeFailedPrecondition).Public("end entity is not in a valid state for enrollment").In(ServiceName)
	ErrEnrollmentNoRemainingRequests = oopsie.Code(connect.CodeFailedPrecondition).Public("end entity has no remaining enrollment requests available").In(ServiceName)
	ErrEnrollmentApprovalRequired    = oopsie.Code(connect.CodeFailedPrecondition).Public("enrollment requires approval before certificate issuance").In(ServiceName)
	ErrEnrollmentPolicyValidation    = endentity.WithPolicyValidation(ErrEnrollmentInvalidData)
)
