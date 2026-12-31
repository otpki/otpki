package certificateprofile

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "certificateprofile"

var (
	ErrCertificateProfileNotFound      = oopsie.Code(connect.CodeNotFound).Public("certificate profile not found").In(ServiceName)
	ErrCertificateProfileAlreadyExists = oopsie.Code(connect.CodeAlreadyExists).Public("certificate profile already exists").In(ServiceName)
	ErrCertificateProfileInvalidData   = oopsie.Code(connect.CodeInvalidArgument).Public("certificate profile data is invalid").In(ServiceName)
)
