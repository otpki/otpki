package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStopUsesShutdownContext(t *testing.T) {
	for _, cancelBeforeStop := range []bool{false, true} {
		name := "drain active request"
		if cancelBeforeStop {
			name = "canceled shutdown"
		}
		t.Run(name, func(t *testing.T) {
			started := make(chan struct{})
			release := make(chan struct{})
			releaseRequest := sync.OnceFunc(func() { close(release) })
			testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				close(started)
				<-release
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(testServer.Close)
			t.Cleanup(releaseRequest)
			client := testServer.Client()
			client.Timeout = 5 * time.Second
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, testServer.URL, nil)
			require.NoError(t, err)
			requestDone := make(chan error, 1)
			go func() {
				response, requestErr := client.Do(request)
				if requestErr == nil {
					requestErr = response.Body.Close()
				}
				requestDone <- requestErr
			}()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("request did not start")
			}

			shutdownStarted := make(chan struct{})
			testServer.Config.RegisterOnShutdown(func() { close(shutdownStarted) })
			server := &Server{http: testServer.Config}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if cancelBeforeStop {
				cancel()
			}
			stopped := make(chan error, 1)
			go func() { stopped <- server.Stop(ctx) }()
			select {
			case <-shutdownStarted:
			case <-time.After(5 * time.Second):
				t.Fatal("shutdown did not start")
			}
			if !cancelBeforeStop {
				select {
				case err := <-stopped:
					t.Fatalf("shutdown returned before the active request completed: %v", err)
				default:
				}
				releaseRequest()
			}
			select {
			case err := <-stopped:
				if cancelBeforeStop {
					require.ErrorIs(t, err, context.Canceled)
				} else {
					require.NoError(t, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("shutdown did not finish")
			}
			releaseRequest()
			select {
			case err := <-requestDone:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("request did not finish")
			}
		})
	}
}
