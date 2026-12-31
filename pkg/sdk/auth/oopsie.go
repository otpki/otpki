package auth

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/oopsie"
	"github.com/samber/oops"
)

func init() {
	oopsie.RegisterContextExtractor(OopsContextExtractor)
}

// OopsContextExtractor enriches oopsie/oops builders with trace/auth metadata
// from context without changing explicit code/public/domain settings.
func OopsContextExtractor(ctx context.Context, builder oops.OopsErrorBuilder) oops.OopsErrorBuilder {
	if ctx == nil {
		return builder
	}

	builder = builder.WithContext(ctx)

	if principal, ok := UserPrincipalFromContext(ctx); ok && principal != nil {
		userID, userData := principalForError(principal)
		if userID != "" {
			builder = builder.User(userID, mapToKV(userData)...)
		}
	}

	if authErr := ErrorFromContext(ctx); authErr != nil {
		builder = builder.With("authentication_error", authErr.Error())
		if authOops, ok := oops.AsOops(authErr); ok {
			if code := authOops.Code(); code != nil {
				builder = builder.With("authentication_error_code", fmt.Sprint(code))
			}
			if public := authOops.Public(); public != "" {
				builder = builder.With("authentication_error_public", public)
			}
		}
	}

	return builder
}

func principalForError(principal *UserPrincipal) (string, map[string]any) {
	var userID string
	userData := map[string]any{}

	if principal.User != nil {
		if id := principal.User.GetIdUUID(); id != uuid.Nil {
			userID = id.String()
			userData["user_id"] = userID
		}
		if username := principal.User.GetUsername(); username != "" {
			if userID == "" {
				userID = username
			}
			userData["username"] = username
		}
	}

	if principal.OIDCIdentity != nil {
		if sub := principal.OIDCIdentity.Sub; sub != "" {
			if userID == "" {
				userID = sub
			}
			userData["oidc_sub"] = sub
		}
		if username := principal.OIDCIdentity.Username; username != "" {
			if userID == "" {
				userID = username
			}
			userData["oidc_username"] = username
		}
		if iss := principal.OIDCIdentity.Iss; iss != "" {
			userData["oidc_issuer"] = iss
		}
	}

	if userID == "" {
		return "", nil
	}

	return userID, userData
}

func mapToKV(values map[string]any) []any {
	if len(values) == 0 {
		return nil
	}

	kv := make([]any, 0, len(values)*2)
	for key, value := range values {
		kv = append(kv, key, value)
	}
	return kv
}
