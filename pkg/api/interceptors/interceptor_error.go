package interceptors

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
)

func ErrorInterceptor() connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			start := time.Now()
			err := next(ctx, spec, stream)
			if err == nil {
				return nil
			}
			return publicConnectError(ctx, err, start)
		}
	}
}

func publicConnectError(ctx context.Context, err error, start time.Time) error {
	if _, ok := errors.AsType[*connect.Error](err); ok {
		return err
	}

	err = oopsie.From(ctx).With("duration", time.Since(start)).Wrap(err)
	return oopsie.ToPublicConnectError(err)
}
