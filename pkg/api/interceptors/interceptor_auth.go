package interceptors

import (
	"context"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki-pkg/oopsie"
	_ "github.com/otpki/otpki/gen/otpki/public/auth/authmeta" // ensure auth map is populated
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/samber/oops"
)

type errorLogMetadata struct {
	code          string
	publicMessage string
	domain        string
	traceID       string
	stack         string
	context       map[string]any
}

func errorMetadata(err error) errorLogMetadata {
	meta := errorLogMetadata{code: "ok"}
	if err == nil {
		return meta
	}

	meta.code = oopsie.ConnectCodeOf(err).String()

	if normalized, ok := oopsie.AsError(err); ok {
		meta.publicMessage = strings.TrimSpace(normalized.Public())
		meta.domain = strings.TrimSpace(normalized.Domain())
		meta.traceID = strings.TrimSpace(normalized.Trace())
		meta.context = normalized.Envelope().Context
		if details := normalized.Details(); details != nil {
			if stack, ok := details["stacktrace"].(string); ok {
				meta.stack = strings.TrimSpace(stack)
			}
		}
		return meta
	}

	oopsErr, ok := errors.AsType[oops.OopsError](err)
	if !ok {
		return meta
	}

	meta.publicMessage = strings.TrimSpace(oopsErr.Public())
	meta.domain = strings.TrimSpace(oopsErr.Domain())
	meta.traceID = strings.TrimSpace(oopsErr.Trace())
	meta.stack = strings.TrimSpace(oopsErr.Stacktrace())
	meta.context = oopsErr.Context()
	return meta
}

func principalForLog(principal *authsdk.UserPrincipal) string {
	if principal == nil {
		return ""
	}
	if principal.User != nil {
		if username := principal.User.GetUsername(); username != "" {
			return username
		}
		if id := principal.User.GetIdUUID(); id != uuid.Nil {
			return id.String()
		}
	}
	if principal.OIDCIdentity != nil {
		if username := principal.OIDCIdentity.Username; username != "" {
			return username
		}
		if sub := principal.OIDCIdentity.Sub; sub != "" {
			return sub
		}
	}
	return ""
}

func withPrincipalOnError(ctx context.Context, err error, principal *authsdk.UserPrincipal) error {
	if err == nil || principal == nil {
		return err
	}

	if _, ok := errors.AsType[*connect.Error](err); ok {
		return err
	}

	if _, ok := authsdk.UserPrincipalFromContext(ctx); !ok {
		ctx = authsdk.WithUserPrincipal(ctx, principal)
	}

	return oopsie.Wrap(ctx, err)
}

// withError records the error on the event. Unauthenticated rejections are
// routine, the client simply presented no usable credential, so they are
// logged as a plain message without the error's stack trace
func withError(event log.Event, err error, code string) log.Event {
	if code == connect.CodeUnauthenticated.String() {
		return event.Str("error", err.Error())
	}
	return event.Err(err)
}

func logRequest(ctx context.Context, logger log.Logger, serviceName string, info *connect.CallInfo) {
	logger.Debug().Ctx(ctx).
		Str("service", serviceName).
		Str("protocol", info.Protocol).
		Str("handler", info.Spec.Procedure).
		Str("stream_type", info.Spec.StreamType.String()).
		Str("method", httpMethodForContext(ctx)).
		Msgf("-> %s %s", httpMethodForContext(ctx), info.Spec.Procedure)
}

func logResponse(ctx context.Context, logger log.Logger, serviceName string, info *connect.CallInfo, principal *authsdk.UserPrincipal, duration time.Duration, err error) {
	errMeta := errorMetadata(err)
	event := logger.Info().Ctx(ctx).
		Str("service", serviceName).
		Str("handler", info.Spec.Procedure).
		Str("stream_type", info.Spec.StreamType.String()).
		Str("method", httpMethodForContext(ctx)).
		Dur("duration", duration)
	if user := principalForLog(principal); user != "" {
		event = event.Str("user", user)
	}
	if err != nil {
		event = withError(event, err, errMeta.code).Str("code", errMeta.code)
		if errMeta.publicMessage != "" {
			event = event.Str("public_message", errMeta.publicMessage)
		}
		if errMeta.domain != "" {
			event = event.Str("domain", errMeta.domain)
		}
		if errMeta.traceID != "" {
			event = event.Str("trace_id", errMeta.traceID)
		}
	} else {
		event = event.Str("code", "ok")
	}
	event.
		Str("protocol", info.Protocol).
		Msgf("<- %s %s", httpMethodForContext(ctx), info.Spec.Procedure)

	if err == nil {
		return
	}

	debugEvent := withError(logger.Debug().Ctx(ctx), err, errMeta.code).
		Str("service", serviceName).
		Str("handler", info.Spec.Procedure).
		Str("stream_type", info.Spec.StreamType.String()).
		Str("method", httpMethodForContext(ctx)).
		Str("code", errMeta.code).
		Dur("duration", duration)
	if user := principalForLog(principal); user != "" {
		debugEvent = debugEvent.Str("user", user)
	}
	if errMeta.publicMessage != "" {
		debugEvent = debugEvent.Str("public_message", errMeta.publicMessage)
	}
	if errMeta.domain != "" {
		debugEvent = debugEvent.Str("domain", errMeta.domain)
	}
	if errMeta.traceID != "" {
		debugEvent = debugEvent.Str("trace_id", errMeta.traceID)
	}
	if len(errMeta.context) > 0 {
		debugEvent = debugEvent.Any("error_context", errMeta.context)
	}
	if errMeta.stack != "" && errMeta.code != connect.CodeUnauthenticated.String() {
		debugEvent = debugEvent.Str("stack", errMeta.stack)
	}
	debugEvent.
		Str("protocol", info.Protocol).
		Msgf("request failed: %s %s", httpMethodForContext(ctx), info.Spec.Procedure)
}

func httpMethodForContext(ctx context.Context) string {
	info, _ := connecthttp.ServerInfoForContext(ctx)
	return info.HTTPMethod()
}

// ConnectInterceptor authenticates every RPC before the handler reads messages.
func ConnectInterceptor(authComponents *authsdk.Components, logger log.Logger, serviceName string) connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			info, _ := connect.CallInfoForServerContext(ctx)
			logRequest(ctx, logger, serviceName, info)
			start := time.Now()
			ctx, principal, err := authenticateConnectRequest(ctx, spec, authComponents)
			if err == nil {
				err = next(ctx, spec, stream)
			}
			err = withPrincipalOnError(ctx, err, principal)
			logResponse(ctx, logger, serviceName, info, principal, time.Since(start), err)
			return err
		}
	}
}

// OverrideUserPrincipalInterceptor associates protocol RPCs with scoped permissions.
func OverrideUserPrincipalInterceptor(principal *authsdk.UserPrincipal, logger log.Logger, serviceName string) connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			info, _ := connect.CallInfoForServerContext(ctx)
			logRequest(ctx, logger, serviceName, info)
			start := time.Now()
			ctx = authsdk.OverrideUserPrincipal(ctx, principal)
			err := withPrincipalOnError(ctx, next(ctx, spec, stream), principal)
			logResponse(ctx, logger, serviceName, info, principal, time.Since(start), err)
			return err
		}
	}
}

func authenticateConnectRequest(ctx context.Context, spec connect.Spec, authComponents *authsdk.Components) (context.Context, *authsdk.UserPrincipal, error) {
	var principal *authsdk.UserPrincipal
	if !authComponents.AuthEnabled {
		principal = authsdk.Anonymous
		ctx = authsdk.OverrideUserPrincipal(ctx, principal)
		if procedure := spec.Procedure; !procedureAllowedWhileAuthDisabled(procedure) {
			return ctx, principal, withPrincipalOnError(ctx, errAuthManagementDisabled(ctx, procedure), principal)
		}
		return ctx, principal, nil
	}

	authRequired := authsdk.IsAuthRequiredProcedure(spec.Procedure)
	ctx = authsdk.WithAuthRequired(ctx, authRequired)
	if !authRequired {
		if existing, ok := authsdk.UserPrincipalFromContext(ctx); ok {
			principal = existing
		}
		return ctx, principal, nil
	}

	if principal, _ = authsdk.UserPrincipalFromContext(ctx); principal == nil {
		var lastErr error
		for _, authenticator := range authComponents.Authenticators {
			if authenticator == nil {
				continue
			}
			result, err := authenticator.ValidateConnectRequest(ctx)
			if err == nil && result != nil {
				principal = result
				break
			}
			lastErr = err
		}
		if principal == nil && lastErr != nil {
			err := oopsie.Code(connect.CodeUnauthenticated).Public("authentication required").In(authsdk.ServiceName).Wrap(ctx, lastErr)
			return ctx, nil, withPrincipalOnError(ctx, err, nil)
		}
	}

	if principal != nil {
		ctx = authsdk.WithUserPrincipal(ctx, principal)
		return ctx, principal, nil
	}

	err := oopsie.Code(connect.CodeUnauthenticated).Public("authentication required").In(authsdk.ServiceName).New(ctx, "authentication failed")
	return ctx, nil, withPrincipalOnError(ctx, err, nil)
}
