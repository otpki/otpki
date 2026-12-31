package authenticators

import (
	"context"
	"errors"
	"slices"
	"strings"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/internal/services/auth/group"
	"github.com/otpki/otpki/internal/services/auth/role"
	"github.com/otpki/otpki/internal/services/auth/user"
	"github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/samber/oops"
	"github.com/zitadel/oidc/v4/pkg/oidc"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// the group/role/permission fan-out below hits store-level caches
// (generated WrapXWithCache) at the auth DI boundary, so a cold principal
// build costs a handful of local lookups instead of remote store reads
func buildUserPrincipal(ctx context.Context, user *authPB.User, groupStore group.Store, roleStore role.Store, oidcIdentity *auth.OIDCIdentity) (*auth.UserPrincipal, error) {
	if user.Disabled {
		return nil, oops.Join(oopsie.In(auth.ServiceName).New(ctx, "user is disabled"), auth.ErrUnauthorized)
	}
	groups, err := groupStore.GetManyGroups(ctx, user.GetGroupsUUID())
	if err != nil {
		return nil, err
	}

	roles, err := roleStore.GetManyRoles(ctx, user.GetRolesUUID())
	if err != nil {
		return nil, err
	}

	permissions := make(map[uuid.UUID][]*authPB.Permission)

	for _, roleDat := range roles {
		rolePermissions, err := roleStore.GetRolePermissions(ctx, roleDat.GetIdUUID())
		if err != nil {
			return nil, err
		}
		permissions[roleDat.GetIdUUID()] = rolePermissions
	}

	return &auth.UserPrincipal{
		OIDCIdentity: oidcIdentity,
		User:         user,
		Groups:       groups,
		Roles:        roles,
		Permissions:  permissions,
	}, nil
}

type tokenClaims struct {
	auth.OIDCIdentity

	// introspection only
	AuthorizedParty string        `json:"azp,omitempty"`
	Active          bool          `json:"active,omitempty"`
	Scope           string        `json:"scope,omitempty"`
	Aud             oidc.Audience `json:"aud,omitempty"`

	// username fallback (common across several providers, including Keycloak)
	PreferredUsername string `json:"preferred_username,omitempty"`
}

func (c *tokenClaims) GetSubject() string {
	return c.Sub
}

func (c *tokenClaims) normalize() {
	// trim required-ish fields
	c.Sub = strings.TrimSpace(c.Sub)
	c.Iss = strings.TrimSpace(c.Iss)
	c.Username = strings.TrimSpace(c.Username)

	// trim optional fields
	c.GivenName = strings.TrimSpace(c.GivenName)
	c.FamilyName = strings.TrimSpace(c.FamilyName)
	c.Email = strings.TrimSpace(c.Email)

	// trim username fallback, allow preferred_username as fallback
	if c.Username == "" && c.PreferredUsername != "" {
		c.Username = strings.TrimSpace(c.PreferredUsername)
	}

	// trim roles/audiences
	c.Roles = dedupeNonEmpty(c.Roles)
	c.Aud = dedupeNonEmpty(c.Aud)
}

func getUserPrincipalFromClaims(
	ctx context.Context,
	tokens *oidc.Tokens[*oidc.IDTokenClaims],
	info *tokenClaims,
	provider *authPB.OIDCProvider,
	userStore user.Store,
	groupStore group.Store,
	roleStore role.Store,
) (*auth.UserPrincipal, error) {
	id := normalizeIdentityFromTokens(tokens, info)
	id.ProviderID = provider.GetIdUUID()
	var clearMissing bool
	if tokens != nil {
		id.IDToken = tokens.IDToken // store for RP-initiated logout
	}
	if err := id.Validate(); err != nil {
		return nil, oops.Join(oopsie.In(auth.ServiceName).Wrapf(ctx, err, "validating OIDC identity"), auth.ErrUnauthenticated)
	}

	// note: if a user id modified outside of the IDP (roles, name, etc.), on next login callback,
	// those changes will be overwritten.
	var roleData []*authPB.Role
	var err error
	if provider.CreateUnknownRoles && len(id.Roles) > 0 {
		roleData, err = roleStore.CreateOrGetManyOIDCRolesByNames(ctx, id.Roles)
	} else {
		roleData, err = roleStore.GetManyRolesByNames(ctx, id.Roles)
	}
	if err != nil {
		return nil, oopsie.In(auth.ServiceName).Wrapf(ctx, err, "loading OIDC roles")
	}

	// create user if they don't exist
	userData, err := userStore.GetUserByOIDCSubjectAndIssuer(ctx, id.Sub, id.Iss)
	if isUserNotFoundErr(err) {
		// adopt a pre-provisioned user that has not been linked to an OIDC
		// identity yet: match on username and claim the row for this sub/iss
		linked, linkErr := linkPreprovisionedUser(ctx, userStore, id)
		if linkErr != nil {
			return nil, linkErr
		}
		if linked != nil {
			userData = linked
			err = nil
		}
	}
	switch {
	case isUserNotFoundErr(err): // no user was found, create one
		if !provider.CreateUnknownUsers {
			return nil, oops.Join(oopsie.In(auth.ServiceName).New(ctx, "unknown OIDC users are not allowed"), auth.ErrUnauthenticated)
		}
		newUser := &authPB.User{
			Username:    id.Username,
			OidcSubject: id.Sub,
			OidcIssuer:  id.Iss,
			FirstName:   id.GivenName,
			LastName:    id.FamilyName,
			Email:       id.Email,
			Description: "Created from OIDC authentication",
		}
		for _, roleDat := range roleData {
			newUser.Roles = append(newUser.Roles, roleDat.Id)
		}
		userID, createErr := userStore.CreateUser(ctx, newUser)
		if createErr != nil {
			// a concurrent first login may already have created the identity,
			// or a pre-provisioned row may have appeared between the lookup
			// and this insert — re-resolve before failing the request
			if resolved := reResolveOIDCUser(ctx, userStore, id, createErr); resolved != nil {
				userData = resolved
			} else {
				return nil, oopsie.In(auth.ServiceName).Wrapf(ctx, createErr, "creating OIDC user")
			}
		} else {
			userData, err = userStore.GetUser(ctx, userID)
			if err != nil {
				return nil, oopsie.In(auth.ServiceName).Wrapf(ctx, err, "loading created OIDC user %s", userID)
			}
		}
	case err != nil: // proper error occurred, return
		return nil, oopsie.In(auth.ServiceName).Wrapf(ctx, err, "loading OIDC user")
	default: // existing user was found, calculate if an update is needed
		needsUpdate := false
		updateMask := &fieldmaskpb.FieldMask{
			Paths: []string{},
		}

		updatedUser := &authPB.User{
			Id: userData.Id,
		}

		// check and update basic fields. Username follows the IDP so the local
		// name stays aligned with the provider's account (it also feeds the
		// common name of minted client certificates).
		if userData.Username != id.Username && id.Username != "" {
			updatedUser.Username = id.Username
			updateMask.Paths = append(updateMask.Paths, "username")
			needsUpdate = true
		}
		if userData.FirstName != id.GivenName && (clearMissing || id.GivenName != "") {
			updatedUser.FirstName = id.GivenName
			updateMask.Paths = append(updateMask.Paths, "first_name")
			needsUpdate = true
		}
		if userData.LastName != id.FamilyName && (clearMissing || id.FamilyName != "") {
			updatedUser.LastName = id.FamilyName
			updateMask.Paths = append(updateMask.Paths, "last_name")
			needsUpdate = true
		}
		if userData.Email != id.Email && (clearMissing || id.Email != "") {
			updatedUser.Email = id.Email
			updateMask.Paths = append(updateMask.Paths, "email")
			needsUpdate = true
		}

		// check and update roles (order doesn't matter)
		userRoleMap := make(map[uuid.UUID]bool)
		for _, roleID := range userData.GetRolesUUID() {
			userRoleMap[roleID] = true
		}
		roleMap := make(map[uuid.UUID]bool)
		roleIDs := make([]uuid.UUID, len(roleData))
		for i, roleDat := range roleData {
			roleMap[roleDat.GetIdUUID()] = true
			roleIDs[i] = roleDat.GetIdUUID()
		}

		// compare role sets
		rolesChanged := false
		if len(userRoleMap) != len(roleMap) {
			rolesChanged = true
		} else {
			for roleID := range roleMap {
				if !userRoleMap[roleID] {
					rolesChanged = true
					break
				}
			}
		}

		if rolesChanged {
			updatedUser.Roles = helpers.UUIDSliceToStringSlice(roleIDs)
			updateMask.Paths = append(updateMask.Paths, "roles")
			needsUpdate = true
		}

		// apply update if needed
		if needsUpdate {
			err = userStore.UpdateUser(ctx, updatedUser, updateMask)
			if oopsie.ConnectCodeOf(err) == connect.CodeAlreadyExists && slices.Contains(updateMask.Paths, "username") {
				// An IDP-side rename can collide with another local row (e.g.
				// an unlinked pre-provisioned user holding the new name).
				// Keep the rest of the claim sync rather than failing auth.
				updateMask.Paths = slices.DeleteFunc(slices.Clone(updateMask.Paths), func(p string) bool {
					return p == "username"
				})
				err = userStore.UpdateUser(ctx, updatedUser, updateMask)
			}
			if err != nil {
				return nil, oopsie.In(auth.ServiceName).Wrapf(ctx, err, "updating OIDC user %s", updatedUser.GetIdUUID())
			}
			// refresh user data after update
			userData, err = userStore.GetUser(ctx, userData.GetIdUUID())
			if err != nil {
				return nil, oopsie.In(auth.ServiceName).Wrapf(ctx, err, "loading updated OIDC user %s", userData.GetIdUUID())
			}
		}
	}
	return buildUserPrincipal(ctx, userData, groupStore, roleStore, id)
}

// linkPreprovisionedUser adopts an existing user row that was provisioned
// ahead of the first OIDC login (e.g. via CreateUser for approval profiles or
// role assignment) by binding the OIDC sub/iss to it. Returns nil when no
// unlinked user with this username exists.
func linkPreprovisionedUser(ctx context.Context, userStore user.Store, id *auth.OIDCIdentity) (*authPB.User, error) {
	if id.Username == "" {
		return nil, nil
	}
	existing, err := userStore.GetUserByUsername(ctx, id.Username)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, nil // best-effort: lookup may be unsupported on remote stores
	}
	if existing.OidcSubject != "" || existing.OidcIssuer != "" {
		if existing.OidcSubject == id.Sub && existing.OidcIssuer == id.Iss {
			// linked to this very identity — a racing first login claimed it
			// between the subject lookup and this username lookup
			return existing, nil
		}
		return nil, oops.Join(
			oopsie.In(auth.ServiceName).Errorf(ctx, "username %q is already linked to a different OIDC identity", id.Username),
			auth.ErrUnauthenticated,
		)
	}
	if err := userStore.UpdateUser(ctx, &authPB.User{
		Id:          existing.Id,
		OidcSubject: id.Sub,
		OidcIssuer:  id.Iss,
	}, &fieldmaskpb.FieldMask{Paths: []string{"oidc_subject", "oidc_issuer"}}); err != nil {
		return nil, oopsie.In(auth.ServiceName).Wrapf(ctx, err, "linking OIDC identity to user %s", existing.GetIdUUID())
	}
	return userStore.GetUser(ctx, existing.GetIdUUID())
}

// isUserNotFoundErr reports whether err is a "no rows" store miss. Local
// stores wrap pgx.ErrNoRows; remote stores surface the connect code instead.
func isUserNotFoundErr(err error) bool {
	return errors.Is(err, pgx.ErrNoRows) || oopsie.ConnectCodeOf(err) == connect.CodeNotFound
}

// reResolveOIDCUser re-resolves the user row after a racing insert already
// claimed the OIDC identity or username unique constraint. Returns nil when
// the create error is not an already-exists collision or no row resolves.
func reResolveOIDCUser(ctx context.Context, userStore user.Store, id *auth.OIDCIdentity, createErr error) *authPB.User {
	if oopsie.ConnectCodeOf(createErr) != connect.CodeAlreadyExists {
		return nil
	}
	if u, err := userStore.GetUserByOIDCSubjectAndIssuer(ctx, id.Sub, id.Iss); err == nil {
		return u
	}
	if linked, err := linkPreprovisionedUser(ctx, userStore, id); err == nil {
		return linked
	}
	return nil
}

func normalizeIdentityFromTokens(tokens *oidc.Tokens[*oidc.IDTokenClaims], info *tokenClaims) *auth.OIDCIdentity {
	id := &auth.OIDCIdentity{}
	if info != nil {
		info.normalize()
		if info.Sub != "" {
			id.Sub = info.Sub
		}
		if info.Iss != "" {
			id.Iss = info.Iss
		}
		id.Aud = info.Aud

		if info.Username != "" {
			id.Username = info.Username
		}
		if id.Username == "" && info.PreferredUsername != "" {
			id.Username = info.PreferredUsername
		}
		id.GivenName = info.GivenName
		id.FamilyName = info.FamilyName
		id.Email = info.Email

		id.Roles = info.Roles
	}

	if tokens != nil && tokens.IDTokenClaims != nil {
		id.Sub = tokens.IDTokenClaims.GetSubject()
		id.Iss = tokens.IDTokenClaims.GetIssuer()
		id.Aud = tokens.IDTokenClaims.GetAudience()
	}

	return id
}

func dedupeNonEmpty(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
