package clientcert

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

var (
	ErrIssuerNotFound    = oopsie.Code(connect.CodeNotFound).Public("client certificate issuer not found").In(ServiceName)
	ErrIssuerInvalidData = oopsie.Code(connect.CodeInvalidArgument).Public("client certificate issuer data is invalid").In(ServiceName)
	ErrMintFailed        = oopsie.Code(connect.CodeInternal).Public("failed to mint client certificate").In(ServiceName)
)
