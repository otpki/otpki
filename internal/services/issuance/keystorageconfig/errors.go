package keystorageconfig

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "keystorageconfig"

var (
	ErrKeyStorageConfigNotFound                    = oopsie.Code(connect.CodeNotFound).Public("key storage configuration not found").In(ServiceName)
	ErrKeyStorageConfigAlreadyExists               = oopsie.Code(connect.CodeAlreadyExists).Public("key storage configuration already exists").In(ServiceName)
	ErrKeyStorageConfigInvalidData                 = oopsie.Code(connect.CodeInvalidArgument).Public("key storage configuration is invalid").In(ServiceName)
	ErrKeyStorageConfigActivationCodeInvalid       = oopsie.Code(connect.CodeInvalidArgument).Public("activation code is invalid").In(ServiceName)
	ErrKeyStorageConfigAutoActivationUninitialized = oopsie.Code(connect.CodeFailedPrecondition).Public("auto activation requires initialization with an activation code").In(ServiceName)
	ErrSecretInvalid                               = oopsie.Code(connect.CodeInvalidArgument).Public("secret data is invalid").In(ServiceName)
)
