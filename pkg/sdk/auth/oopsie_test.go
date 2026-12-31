package auth

import (
	"context"
	"testing"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/samber/oops"
	"go.opentelemetry.io/otel/trace"
)

func TestOopsContextExtractorAddsPrincipalMetadata(t *testing.T) {
	userID := uuid.MustParse("019dd110-8092-79fa-8236-1eef39a9993a")
	ctx := WithUserPrincipal(context.Background(), &UserPrincipal{
		User: &authPB.User{
			Id:       userID.String(),
			Username: "alice",
		},
	})

	err := OopsContextExtractor(ctx, oops.FromContext(context.Background())).New("boom")
	oopsErr, ok := oops.AsOops(err)
	if !ok {
		t.Fatalf("expected oops error, got %T", err)
	}

	gotUserID, userData := oopsErr.User()
	if gotUserID != userID.String() {
		t.Fatalf("unexpected user id: %q", gotUserID)
	}
	if userData["username"] != "alice" {
		t.Fatalf("unexpected user data: %#v", userData)
	}
}

func TestOopsContextExtractorAddsOIDCMetadata(t *testing.T) {
	ctx := WithUserPrincipal(context.Background(), &UserPrincipal{
		OIDCIdentity: &OIDCIdentity{
			Sub:      "sub-123",
			Iss:      "https://issuer.example",
			Username: "alice-oidc",
		},
	})

	err := OopsContextExtractor(ctx, oops.FromContext(context.Background())).New("boom")
	oopsErr, ok := oops.AsOops(err)
	if !ok {
		t.Fatalf("expected oops error, got %T", err)
	}

	gotUserID, userData := oopsErr.User()
	if gotUserID != "sub-123" {
		t.Fatalf("unexpected user id: %q", gotUserID)
	}
	if userData["oidc_username"] != "alice-oidc" || userData["oidc_issuer"] != "https://issuer.example" {
		t.Fatalf("unexpected user data: %#v", userData)
	}
}

func TestOopsContextExtractorAddsAuthenticationErrorMetadata(t *testing.T) {
	authErr := oops.Code("permission_denied").Public("permission denied").New("denied")
	ctx := WithError(context.Background(), authErr)

	err := OopsContextExtractor(ctx, oops.FromContext(context.Background())).New("boom")
	oopsErr, ok := oops.AsOops(err)
	if !ok {
		t.Fatalf("expected oops error, got %T", err)
	}

	if got := oopsErr.Context()["authentication_error"]; got != "denied" {
		t.Fatalf("unexpected auth error: %#v", got)
	}
	if got := oopsErr.Context()["authentication_error_code"]; got != "permission_denied" {
		t.Fatalf("unexpected auth error code: %#v", got)
	}
	if got := oopsErr.Context()["authentication_error_public"]; got != "permission denied" {
		t.Fatalf("unexpected auth error public: %#v", got)
	}
}

func TestOopsContextExtractorAddsTraceSpanMetadata(t *testing.T) {
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    trace.TraceID{1, 2, 3},
		SpanID:     trace.SpanID{4, 5, 6},
		TraceFlags: trace.FlagsSampled,
		Remote:     true,
	})
	ctx := trace.ContextWithSpanContext(context.Background(), sc)

	err := OopsContextExtractor(ctx, oops.FromContext(context.Background())).New("boom")
	oopsErr, ok := oops.AsOops(err)
	if !ok {
		t.Fatalf("expected oops error, got %T", err)
	}

	if oopsErr.Trace() != sc.TraceID().String() {
		t.Fatalf("unexpected trace: %q", oopsErr.Trace())
	}
	if oopsErr.Span() != sc.SpanID().String() {
		t.Fatalf("unexpected span: %q", oopsErr.Span())
	}
}

func TestOopsContextExtractorLeavesEmptyContextAlone(t *testing.T) {
	err := OopsContextExtractor(context.Background(), oops.FromContext(context.Background())).New("boom")
	oopsErr, ok := oops.AsOops(err)
	if !ok {
		t.Fatalf("expected oops error, got %T", err)
	}

	if _, userData := oopsErr.User(); len(userData) != 0 {
		t.Fatalf("expected no user data: %#v", userData)
	}
	if len(oopsErr.Context()) != 0 {
		t.Fatalf("expected no context: %#v", oopsErr.Context())
	}
}

func TestMapToKVEmpty(t *testing.T) {
	if got := mapToKV(nil); got != nil {
		t.Fatalf("expected nil kv, got %#v", got)
	}
}

func TestOopsContextExtractorHandlesNilContext(t *testing.T) {
	err := OopsContextExtractor(context.TODO(), oops.FromContext(context.Background())).New("boom")
	if _, ok := oops.AsOops(err); !ok {
		t.Fatalf("expected oops error, got %T", err)
	}
}
