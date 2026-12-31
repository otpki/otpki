package authenticators

import (
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
)

// Authenticators run before a user principal exists, so the lookups they
// perform against user/role/group/provider stores run under dedicated
// least-privilege robot identities instead of the super-admin principal.

// oidcServicePrincipal backs the interactive OIDC login/callback/logout
// handlers and the bearer token validator. Both resolve users from IdP claims
// and may provision unknown users/roles when the provider is configured to.
var oidcServicePrincipal = authsdk.NewServicePrincipal("oidc-authenticator",
	authsdk.Allow(authPB.Resource_RESOURCE_OIDC_PROVIDER, authPB.Action_ACTION_READ),
	authsdk.Allow(authPB.Resource_RESOURCE_USER,
		authPB.Action_ACTION_READ,
		authPB.Action_ACTION_CREATE,
		authPB.Action_ACTION_UPDATE,
	),
	authsdk.Allow(authPB.Resource_RESOURCE_ROLE,
		authPB.Action_ACTION_READ,
		authPB.Action_ACTION_CREATE,
	),
	authsdk.Allow(authPB.Resource_RESOURCE_GROUP, authPB.Action_ACTION_READ),
)

// certGrantServicePrincipal backs the X.509 direct-grant validator, which
// exchanges client certificates for access tokens at an OIDC provider and
// resolves (and may provision) users from the resulting token claims.
var certGrantServicePrincipal = authsdk.NewServicePrincipal("certificate-authenticator",
	authsdk.Allow(authPB.Resource_RESOURCE_OIDC_PROVIDER, authPB.Action_ACTION_READ),
	authsdk.Allow(authPB.Resource_RESOURCE_USER,
		authPB.Action_ACTION_READ,
		authPB.Action_ACTION_CREATE,
		authPB.Action_ACTION_UPDATE,
	),
	authsdk.Allow(authPB.Resource_RESOURCE_ROLE,
		authPB.Action_ACTION_READ,
		authPB.Action_ACTION_CREATE,
	),
	authsdk.Allow(authPB.Resource_RESOURCE_GROUP, authPB.Action_ACTION_READ),
)
