package auth

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/samber/oops"
)

const ServiceName = "auth"

var (
	ErrUnauthorized    = oops.Code(connect.CodePermissionDenied).Public("permission denied").In(ServiceName).New("unauthorized")
	ErrUnauthenticated = oops.Code(connect.CodeUnauthenticated).Public("authentication required").In(ServiceName).New("unauthenticated")
)

type userPrincipalCtxKey struct{}

type ScopeMode int

const (
	ScopeModeNone   = iota // 0
	ScopeModeAll           // 1 no object id filters
	ScopeModeOnly          // 2 allow list of object ids
	ScopeModeExcept        // 3 deny list for these ids
)

type PermissionScope struct {
	Mode      ScopeMode `json:"mode"`
	ObjectIDs []string  `json:"object_ids"`
}

func permissionScopeKey(resource authPB.Resource, action authPB.Action) string {
	return resource.String() + ":" + action.String()
}

type UserPrincipal struct { //nolint:recvcheck // Preserve JSON marshaling on values and pointers, pointer unmarshaling and nil-safe principal checks.
	OIDCIdentity *OIDCIdentity                      `json:"oidc_identity"`
	User         *authPB.User                       `json:"user"`
	Groups       []*authPB.Group                    `json:"groups"`
	Roles        []*authPB.Role                     `json:"roles"`
	Permissions  map[uuid.UUID][]*authPB.Permission `json:"permissions"` // map of role ID to permissions
}

func UserPrincipalFromContext(ctx context.Context) (*UserPrincipal, bool) {
	v := ctx.Value(userPrincipalCtxKey{})
	if v == nil {
		return nil, false
	}
	principal, ok := v.(*UserPrincipal)
	return principal, ok
}

func WithUserPrincipal(ctx context.Context, identity *UserPrincipal) context.Context {
	ctx = context.WithValue(ctx, userPrincipalCtxKey{}, identity)
	return context.WithValue(ctx, permissionScopeCacheCtxKey{}, newPermissionScopeCache())
}

type OIDCIdentity struct {
	// required
	Sub      string `json:"sub"`
	Iss      string `json:"iss"`
	Username string `json:"username"`

	// optional
	GivenName  string    `json:"given_name,omitempty"`
	FamilyName string    `json:"family_name,omitempty"`
	Email      string    `json:"email,omitempty"`
	Roles      []string  `json:"roles,omitempty"`
	Aud        []string  `json:"aud,omitempty"`
	ProviderID uuid.UUID `json:"-"` // used to track which provider was used to authenticate (not used for bearer validation)
	IDToken    string    `json:"-"` // used for RP initiated logout (not used for bearer validation)
	Origin     string    `json:"-"` // public origin the user logged in from, recorded so post-logout redirects return there (not used for bearer validation)
}

func (id *OIDCIdentity) Validate() error {
	missing := make([]string, 0, 3)
	if strings.TrimSpace(id.Sub) == "" {
		missing = append(missing, "sub")
	}
	if strings.TrimSpace(id.Iss) == "" {
		missing = append(missing, "iss")
	}
	if strings.TrimSpace(id.Username) == "" {
		missing = append(missing, "username")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required claim(s): %s", strings.Join(missing, ", "))
	}
	return nil
}

type Authenticator interface {
	ValidateHTTPRequest(w http.ResponseWriter, r *http.Request) (*UserPrincipal, error)
	ValidateConnectRequest(ctx context.Context) (*UserPrincipal, error)
}

// Components holds all interceptor dependencies
type Components struct {
	Authenticators []Authenticator
	AuthEnabled    bool
}

// LoginState holds state during OIDC authentication flow
type LoginState struct {
	ProviderID uuid.UUID
	// ReturnTo is the URL to redirect to after successful authentication
	ReturnTo string
	// RedirectURI is the redirect_uri sent on the authorization request. Stored
	// so the callback's token exchange uses the identical value even if the
	// callback request carries different proxy headers than the login request.
	RedirectURI string
	// Origin is the public origin implied by the redirect_uri
	// (scheme://host plus any stripped path prefix). Stored so callback and
	// logout redirects return to the same entrypoint without reading proxy
	// headers again.
	Origin string
}

type authenticationErrCtxKey struct{}

func WithError(ctx context.Context, err error) context.Context {
	return context.WithValue(ctx, authenticationErrCtxKey{}, err)
}

func ErrorFromContext(ctx context.Context) error {
	v := ctx.Value(authenticationErrCtxKey{})
	if v == nil {
		return nil
	}
	err, ok := v.(error)
	if !ok {
		return fmt.Errorf("authentication context contains a non-error value")
	}
	return err
}

type WrapperGetter interface {
	GetUnderlying() any
}
