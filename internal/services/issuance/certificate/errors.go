package certificate

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "certificate"

var (
	ErrCertificateNotFound    = oopsie.Code(connect.CodeNotFound).Public("certificate not found").In(ServiceName)
	ErrCertificateInvalidData = oopsie.Code(connect.CodeInvalidArgument).Public("certificate data is invalid").In(ServiceName)
)
