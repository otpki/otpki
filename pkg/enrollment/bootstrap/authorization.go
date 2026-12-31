package bootstrap

import (
	"context"

	"github.com/otpki/otpki/pkg/enrollment/trust"
)

// Authorization is used in bootstrap code to verify the supplied authentication data
// the string and byte slice are passed through to the implementation
// a successful check returns the trusted certificate identity
type Authorization interface {
	Verify(context.Context, string, []byte) (*trust.Identity, error)
}
