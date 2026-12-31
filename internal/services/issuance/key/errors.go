package key

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "key"

var (
	ErrKeyNotFound      = oopsie.Code(connect.CodeNotFound).Public("key not found").In(ServiceName)
	ErrKeyAlreadyExists = oopsie.Code(connect.CodeAlreadyExists).Public("key already exists").In(ServiceName)
	ErrKeyInvalidData   = oopsie.Code(connect.CodeInvalidArgument).Public("key data is invalid").In(ServiceName)
)
