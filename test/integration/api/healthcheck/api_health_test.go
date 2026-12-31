package healthcheck_test

import (
	"testing"

	"github.com/otpki/otpki/test/integration/api"
	"github.com/stretchr/testify/assert"
	healthv1 "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestBasicRouteHealth(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		resp, data := client.Get(t, "/not/a/route")
		api.CheckResponse(t, resp, data, 404)
		resp, data = client.Get(t, "/healthz")
		api.CheckResponse(t, resp, data, 200)

		var heathResp healthv1.HealthCheckResponse
		if err := protojson.Unmarshal(data, &heathResp); err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, heathResp.Status, healthv1.HealthCheckResponse_SERVING)
	})
}
