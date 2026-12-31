package extendedkeyusage

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "extendedkeyusage"

var (
	ErrExtendedKeyUsageNotFound      = oopsie.Code(connect.CodeNotFound).Public("extended key usage not found").In(ServiceName)
	ErrExtendedKeyUsageAlreadyExists = oopsie.Code(connect.CodeAlreadyExists).Public("extended key usage already exists").In(ServiceName)
	ErrExtendedKeyUsageInvalidData   = oopsie.Code(connect.CodeInvalidArgument).Public("extended key usage data is invalid").In(ServiceName)
)
