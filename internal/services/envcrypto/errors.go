package envcrypto

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "envcrypto"

var ErrEnvCryptoNotConfigured = oopsie.Code(connect.CodeFailedPrecondition).Public("environment encryption is not configured").In(ServiceName)
