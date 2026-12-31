package certificateauthority

import (
	"context"

	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "certificateauthority"

var (
	ErrCertificateAuthorityNotFound               = oopsie.Code(connect.CodeNotFound).Public("certificate authority not found").In(ServiceName)
	ErrCertificateAuthorityAlreadyExists          = oopsie.Code(connect.CodeAlreadyExists).Public("certificate authority already exists").In(ServiceName)
	ErrCertificateAuthorityInvalidData            = oopsie.Code(connect.CodeInvalidArgument).Public("certificate authority data is invalid").In(ServiceName)
	ErrCertificateAuthorityConcurrentUpdate       = oopsie.Code(connect.CodeAborted).Public("certificate authority was modified by another request").In(ServiceName)
	ErrCertificateAuthorityKeyNotActive           = oopsie.Code(connect.CodeFailedPrecondition).Public("certificate authority signing key is not active").In(ServiceName)
	ErrCertificateAuthorityPublicKeyNotUnique     = oopsie.Code(connect.CodeInvalidArgument).Public("public key is already certified for another end entity or has no recorded owner").In(ServiceName)
	ErrCertificateAuthorityKeyReuse               = oopsie.Code(connect.CodeInvalidArgument).Public("public key was already certified by this certificate authority").In(ServiceName)
	ErrCertificateAuthorityCertificateNotFound    = oopsie.Code(connect.CodeNotFound).Public("certificate authority certificate not found").In(ServiceName)
	ErrCertificateAuthorityMissingCRLSignKeyUsage = oopsie.Code(connect.CodeFailedPrecondition).Public("certificate authority certificate does not have the cRLSign key usage").In(ServiceName)
	ErrRevocationListNotFound                     = oopsie.Code(connect.CodeNotFound).Public("revocation list not found").In(ServiceName)
	ErrRevocationListInvalidData                  = oopsie.Code(connect.CodeInvalidArgument).Public("revocation list data is invalid").In(ServiceName)
)

// AuthorityValidationError carries provider validation details to the API caller.
func AuthorityValidationError(ctx context.Context, err error) error {
	return ErrCertificateAuthorityInvalidData.Public(err.Error()).Wrap(ctx, err)
}
