package endentity

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "endentity"

var (
	ErrEndEntityNotFound         = oopsie.Code(connect.CodeNotFound).Public("end entity not found").In(ServiceName)
	ErrEndEntityAlreadyExists    = oopsie.Code(connect.CodeAlreadyExists).Public("end entity already exists").In(ServiceName)
	ErrEndEntityInvalidData      = oopsie.Code(connect.CodeInvalidArgument).Public("end entity data is invalid").In(ServiceName)
	ErrEndEntityConcurrentUpdate = oopsie.Code(connect.CodeAborted).Public("end entity was modified by another request").In(ServiceName)
)

var ErrEndEntityPolicyValidation = WithPolicyValidation(ErrEndEntityInvalidData)

const (
	policyValidationDetail = "enrollment_error"
	policyValidationKind   = "profile_policy_rejected"
)

func WithPolicyValidation(builder oopsie.Builder) oopsie.Builder {
	return builder.With(policyValidationDetail, policyValidationKind)
}

func IsPolicyValidation(err error) bool {
	if err == nil {
		return false
	}
	normalized := oopsie.FromError(err)
	if kind, _ := normalized.Envelope().Context[policyValidationDetail].(string); kind != "" {
		return kind == policyValidationKind
	}
	if kind, _ := normalized.Details()[policyValidationDetail].(string); kind != "" {
		return kind == policyValidationKind
	}
	if nested, ok := normalized.Details()["context"].(map[string]any); ok {
		kind, _ := nested[policyValidationDetail].(string)
		return kind == policyValidationKind
	}
	return false
}
