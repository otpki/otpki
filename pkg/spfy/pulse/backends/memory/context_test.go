package memory_test

import (
	"context"
	"testing"
	"time"

	"github.com/otpki/otpki/pkg/spfy/pulse"
	"github.com/otpki/otpki/pkg/spfy/pulse/backends/memory"
	"github.com/stretchr/testify/require"
)

func TestSubscriptionKeepsContextAndCancellation(t *testing.T) {
	type key struct{}
	ctx, cancel := context.WithTimeout(context.WithValue(t.Context(), key{}, "subscription"), 5*time.Second)
	defer cancel()
	backend := memory.New(memory.DefaultConfig())
	defer func() { _ = backend.Shutdown(t.Context()) }()
	observed := make(chan context.Context, 1)
	stopped := make(chan error, 1)
	sub, err := backend.Subscribe(ctx, "context", func(ctx context.Context, _ pulse.Message) error {
		observed <- ctx
		<-ctx.Done()
		stopped <- ctx.Err()
		return ctx.Err()
	}, pulse.SubscribeOptions{})
	require.NoError(t, err)
	defer func() { _ = sub.Close(t.Context()) }()
	require.NoError(t, backend.Publish(t.Context(), "context", pulse.Message{}, pulse.PublishOptions{}))
	select {
	case received := <-observed:
		require.Same(t, ctx, received)
		require.Equal(t, "subscription", received.Value(key{}))
	case <-ctx.Done():
		t.Fatal("subscription did not receive the message")
	}
	cancel()
	select {
	case err := <-stopped:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("subscription handler did not observe cancellation")
	}
}

func TestRPCUsesEachRequestContext(t *testing.T) {
	type key struct{}
	backend := memory.New(memory.DefaultConfig())
	defer func() { _ = backend.Shutdown(t.Context()) }()
	sub, err := backend.Handle(context.WithValue(t.Context(), key{}, "subscription"), "context", func(ctx context.Context, _ pulse.Message) (pulse.Message, error) {
		value, ok := ctx.Value(key{}).(string)
		if !ok {
			return pulse.Message{}, context.Canceled
		}
		return pulse.Message{Data: []byte(value)}, nil
	}, pulse.SubscribeOptions{})
	require.NoError(t, err)
	defer func() { _ = sub.Close(t.Context()) }()
	for _, value := range []string{"first request", "second request"} {
		ctx, cancel := context.WithTimeout(context.WithValue(t.Context(), key{}, value), time.Second)
		reply, err := backend.Request(ctx, "context", pulse.Message{}, pulse.RequestOptions{})
		cancel()
		require.NoError(t, err)
		require.Equal(t, value, string(reply.Data))
	}
}
