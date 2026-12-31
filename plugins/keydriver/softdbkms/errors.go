package softdbkms

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const domain = "issuance.keydriver.softdbkms"

var (
	ErrSoftDBKMSKeyInvalid      = oopsie.Code(connect.CodeInvalidArgument).Public("SoftDBKMS key data is invalid").In(domain)
	ErrSoftDBKMSOperationFailed = oopsie.Code(connect.CodeInternal).Public("SoftDBKMS operation failed").In(domain)
	ErrSoftDBKMSKeyStateInvalid = oopsie.Code(connect.CodeFailedPrecondition).Public("SoftDBKMS key is not in a valid state for this operation").In(domain)
	ErrSoftDBKMSNotImplemented  = oopsie.Code(connect.CodeUnimplemented).Public("operation is not implemented for SoftDBKMS").In(domain)
)
