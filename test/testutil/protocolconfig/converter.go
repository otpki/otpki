// Package protocolconfig provides shared checks for protocol-config converters.
package protocolconfig

import (
	"context"
	"testing"

	protocolConfigPB "github.com/otpki/otpki/gen/otpki/common/core/protocol_config/v1"
	_ "github.com/otpki/otpki/pkg/sdk/auth" // Register the application's error-context extractor.
	"github.com/samber/oops"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// CheckConverterErrors checks the common invalid inputs and their error context.
// empty must be a non-nil, empty message of the converter's protocol-config type.
func CheckConverterErrors[T proto.Message](
	t *testing.T,
	protocolType, domain string,
	empty T,
	to func(context.Context, T) (*protocolConfigPB.ProtocolConfig, error),
	from func(context.Context, *protocolConfigPB.ProtocolConfig) (T, error),
) {
	t.Helper()
	packed, err := anypb.New(empty)
	require.NoError(t, err)
	packed.Value = []byte{0xff}
	var zero T
	for _, tc := range []struct {
		name string
		run  func(context.Context) error
	}{
		{"nil config", func(ctx context.Context) error {
			_, err := to(ctx, zero)
			return err
		}},
		{"nil envelope", func(ctx context.Context) error {
			_, err := from(ctx, nil)
			return err
		}},
		{"wrong protocol", func(ctx context.Context) error {
			_, err := from(ctx, &protocolConfigPB.ProtocolConfig{ProtocolType: "other", ConfigData: &anypb.Any{}})
			return err
		}},
		{"missing payload", func(ctx context.Context) error {
			_, err := from(ctx, &protocolConfigPB.ProtocolConfig{ProtocolType: protocolType})
			return err
		}},
		{"corrupt payload", func(ctx context.Context) error {
			_, err := from(ctx, &protocolConfigPB.ProtocolConfig{ProtocolType: protocolType, ConfigData: packed})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			CheckErrorPreservesRequestTrace(t, domain, tc.run)
		})
	}
}

// CheckErrorPreservesRequestTrace checks structured error metadata for an operation.
func CheckErrorPreservesRequestTrace(t *testing.T, domain string, run func(context.Context) error) {
	t.Helper()
	span := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: trace.TraceID{1}, SpanID: trace.SpanID{2},
	})
	ctx := trace.ContextWithSpanContext(t.Context(), span)
	err := run(ctx)
	require.Error(t, err)
	failure, ok := oops.AsOops(err)
	require.True(t, ok, "expected structured error")
	require.Equal(t, span.TraceID().String(), failure.Trace())
	require.Equal(t, span.SpanID().String(), failure.Span())
	require.Equal(t, domain, failure.Domain())
}
