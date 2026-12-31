package certificateextension

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "certificateextension"

var (
	ErrCertificateExtensionNotFound      = oopsie.Code(connect.CodeNotFound).Public("certificate extension not found").In(ServiceName)
	ErrCertificateExtensionAlreadyExists = oopsie.Code(connect.CodeAlreadyExists).Public("certificate extension already exists").In(ServiceName)
	ErrCertificateExtensionInvalidData   = oopsie.Code(connect.CodeInvalidArgument).Public("certificate extension data is invalid").In(ServiceName)
)
