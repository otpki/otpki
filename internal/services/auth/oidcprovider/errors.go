package oidcprovider

import (
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

const ServiceName = "auth_oidcprovider"

var (
	ErrOIDCProviderNotFound      = oopsie.Code(connect.CodeNotFound).Public("OIDC provider not found").In(ServiceName)
	ErrOIDCProviderAlreadyExists = oopsie.Code(connect.CodeAlreadyExists).Public("OIDC provider already exists").In(ServiceName)
	ErrOIDCProviderInvalidData   = oopsie.Code(connect.CodeInvalidArgument).Public("OIDC provider data is invalid").In(ServiceName)
)
