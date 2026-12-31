package interceptors

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

func TestToPublicConnectErrorUsesOopsiePublicMessageAndCode(t *testing.T) {
	err := oopsie.Code(connect.CodeFailedPrecondition).
		Public("public failure").
		In("test").
		New(context.Background(), "internal failure")

	got := oopsie.ToPublicConnectError(err)

	var connectErr *connect.Error
	if !errors.As(got, &connectErr) {
		t.Fatalf("expected *connect.Error, got %T", got)
	}
	if connectErr.Code() != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want %v", connectErr.Code(), connect.CodeFailedPrecondition)
	}
	if connectErr.Message() != "public failure" {
		t.Fatalf("message = %q, want %q", connectErr.Message(), "public failure")
	}
}

func TestToPublicConnectErrorFallsBackToInternalMessage(t *testing.T) {
	err := oopsie.In("test").New(context.Background(), "real internal message")

	got := oopsie.ToPublicConnectError(err)

	var connectErr *connect.Error
	if !errors.As(got, &connectErr) {
		t.Fatalf("expected *connect.Error, got %T", got)
	}
	if connectErr.Code() != connect.CodeInternal {
		t.Fatalf("code = %v, want %v", connectErr.Code(), connect.CodeInternal)
	}
	if connectErr.Message() != "real internal message" {
		t.Fatalf("message = %q, want %q", connectErr.Message(), "real internal message")
	}
}

func TestToPublicConnectErrorBestEffortPlainError(t *testing.T) {
	got := oopsie.ToPublicConnectError(errors.New("plain failure"))

	var connectErr *connect.Error
	if !errors.As(got, &connectErr) {
		t.Fatalf("expected *connect.Error, got %T", got)
	}
	if connectErr.Code() != connect.CodeInternal {
		t.Fatalf("code = %v, want %v", connectErr.Code(), connect.CodeInternal)
	}
	if connectErr.Message() != "plain failure" {
		t.Fatalf("message = %q, want %q", connectErr.Message(), "plain failure")
	}
}

func TestCodeOfUnderstandsOopsieErrors(t *testing.T) {
	err := oopsie.Code(connect.CodeUnauthenticated).
		Public("authentication required").
		New(context.Background(), "unauthenticated")

	if got := oopsie.ConnectCodeOf(err); got != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want %v", got, connect.CodeUnauthenticated)
	}
}
