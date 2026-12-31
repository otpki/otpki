package interceptors

import (
	"context"
	"strings"

	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
	groupv1connect "github.com/otpki/otpki/gen/otpki/public/auth/group/v1/groupv1connect"
	oidcproviderv1connect "github.com/otpki/otpki/gen/otpki/public/auth/oidc_provider/v1/oidc_providerv1connect"
	resourcev1connect "github.com/otpki/otpki/gen/otpki/public/auth/resource/v1/resourcev1connect"
	rolev1connect "github.com/otpki/otpki/gen/otpki/public/auth/role/v1/rolev1connect"
	userv1connect "github.com/otpki/otpki/gen/otpki/public/auth/user/v1/userv1connect"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
)

// Auth services are unreachable while auth is disabled
var authDisabledBlockedServices = map[string]struct{}{
	userv1connect.UserServiceName:                 {},
	rolev1connect.RoleServiceName:                 {},
	groupv1connect.GroupServiceName:               {},
	oidcproviderv1connect.OIDCProviderServiceName: {},
	resourcev1connect.ResourceServiceName:         {},
}

// The UI still needs these to bootstrap while auth is disabled
var authDisabledAllowedProcedures = map[string]struct{}{
	userv1connect.UserServiceGetCurrentUserProcedure:                       {},
	userv1connect.UserServiceCheckCurrentUserPermissionProcedure:           {},
	oidcproviderv1connect.OIDCProviderServiceGetOIDCProviderNamesProcedure: {},
}

// Check if rpc is allowed while auth disabled (auth related rpcs arent)
func procedureAllowedWhileAuthDisabled(procedure string) bool {
	if _, ok := authDisabledAllowedProcedures[procedure]; ok {
		return true
	}
	service := strings.TrimPrefix(procedure, "/")
	if i := strings.IndexByte(service, '/'); i >= 0 {
		service = service[:i]
	}
	_, blocked := authDisabledBlockedServices[service]
	return !blocked
}

func errAuthManagementDisabled(ctx context.Context, procedure string) error {
	return oopsie.Code(connect.CodePermissionDenied).
		Public("auth management is not available while authentication is disabled").
		In(authsdk.ServiceName).
		Errorf(ctx, "procedure %s blocked while auth disabled", procedure)
}
