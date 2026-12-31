package bootstrap

import (
	"context"

	capb "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	enrollpb "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

// Intent is the request data handed to the enrollment executor
// the request has already been parsed and proof of possession has been checked
// it intentionally does not carry passwords or choices that would grant extra privileges
type Intent struct {
	Artifact       *capb.CertificateAuthorityArtifact
	ProviderConfig *anypb.Any
	// identifies the original transaction or request without interpreting its contents
	RequestIdentity []byte
	// tells the executor whether this is continuing an earlier request
	Continuation bool
}

// Result returns the enrollment response along with the attempt identifier
type Result struct {
	AttemptID string
	Response  *enrollpb.EnrollmentResponse
}

// Executor is anything that can process an enrollment intent
type Executor interface {
	Execute(context.Context, Intent) (*Result, error)
}

// ExecuteFunc is an adapter that lets a regular function be used wherever an executor is expected
type ExecuteFunc func(context.Context, Intent) (*Result, error)

func (f ExecuteFunc) Execute(ctx context.Context, in Intent) (*Result, error) {
	// forward the interface call to the wrapped function
	return f(ctx, in)
}
