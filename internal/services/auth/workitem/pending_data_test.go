package workitem_test

import (
	"context"
	"testing"

	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	_ "github.com/otpki/otpki/pkg/sdk/auth" // Register the application's error-context extractor.
	"github.com/samber/oops"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestPendingDataErrorsPreserveRequestTrace(t *testing.T) {
	span := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: trace.TraceID{1}, SpanID: trace.SpanID{2},
	})
	ctx := trace.ContextWithSpanContext(t.Context(), span)

	for _, tc := range []struct {
		name string
		run  func(context.Context) error
	}{
		{
			name: "nil payload",
			run: func(ctx context.Context) error {
				_, err := workitem.NewPendingData(ctx, nil)
				return err
			},
		},
		{
			name: "missing pending data",
			run: func(ctx context.Context) error {
				return workitem.UnmarshalPendingData(ctx, nil, &wrapperspb.StringValue{})
			},
		},
		{
			name: "model with corrupt envelope",
			run: func(ctx context.Context) error {
				_, err := workitem.ModelToProto(ctx, &sqlDB.WorkItem{PendingData: []byte{0xff}})
				return err
			},
		},
		{
			name: "model and approvals with corrupt envelope",
			run: func(ctx context.Context) error {
				_, err := workitem.ModelToProtoWithApprovals(ctx, &sqlDB.WorkItem{PendingData: []byte{0xff}}, nil)
				return err
			},
		},
		{
			name: "protobuf with invalid envelope text",
			run: func(ctx context.Context) error {
				_, err := workitem.ProtoToModel(ctx, &authPB.WorkItem{
					PendingData: &anypb.Any{TypeUrl: string([]byte{0xff})},
				})
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run(ctx)
			if err == nil {
				t.Fatal("expected pending-data error")
			}
			failure, ok := oops.AsOops(err)
			if !ok {
				t.Fatalf("expected structured error, got %T", err)
			}
			if failure.Trace() != span.TraceID().String() || failure.Span() != span.SpanID().String() {
				t.Fatalf("request trace lost: trace=%q span=%q", failure.Trace(), failure.Span())
			}
			if failure.Domain() != workitem.ServiceName {
				t.Fatalf("error domain changed: %q", failure.Domain())
			}
		})
	}
}
