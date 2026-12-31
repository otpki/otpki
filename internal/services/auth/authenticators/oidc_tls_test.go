package authenticators

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/outboundtls"
	"github.com/otpki/otpki/pkg/tenancy"
	"github.com/stretchr/testify/require"
)

func TestOIDCTransportTrust(t *testing.T) {
	mux := http.NewServeMux()
	server := httptest.NewUnstartedServer(mux)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                server.URL,
			"authorization_endpoint":                server.URL + "/authorize",
			"token_endpoint":                        server.URL + "/token",
			"jwks_uri":                              server.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	caFile := filepath.Join(t.TempDir(), "oidc-ca.pem")
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	require.NoError(t, os.WriteFile(caFile, []byte(certPEM), 0o600))
	envConfig, err := config.LoadConfigWithOptions(config.LoadOptions{Env: map[string]string{
		"OTPKI_OUTBOUND_TLS_VERIFY": "true",
		"OTPKI_OUTBOUND_TLS_CA":     certPEM + "," + certPEM,
	}})
	require.NoError(t, err)
	require.Equal(t, []string{certPEM, certPEM}, envConfig.OutboundTLS.CA)

	provider := &authPB.OIDCProvider{IssuerUrl: server.URL, ClientId: "test", RedirectUrl: "https://app.example/auth/callback"}
	for _, tc := range []struct {
		name   string
		config outboundtls.Config
	}{
		{name: "standalone default accepts the local certificate"},
		{name: "verification requires a trusted issuer", config: outboundtls.Config{Verify: true}},
		{name: "verification with a custom trust bundle", config: outboundtls.Config{Verify: true, CA: []string{caFile}}},
		{name: "verification with certificates from the environment", config: envConfig.OutboundTLS},
		{name: "file and inline certificates together", config: outboundtls.Config{Verify: true, CA: []string{caFile, certPEM}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy, err := tc.config.Load()
			require.NoError(t, err)
			ctx := t.Context()
			backchannel := newOIDCBackchannel(policy.HTTPTransport(nil), 0)
			transport, ok := backchannel.client.Transport.(*http.Transport)
			require.True(t, ok)
			t.Cleanup(transport.CloseIdleConnections)
			require.Equal(t, !tc.config.Verify, transport.TLSClientConfig.InsecureSkipVerify)
			require.Equal(t, uint16(tls.VersionTLS12), transport.TLSClientConfig.MinVersion)

			relyingParties := newRelyingPartyCache(nil, nil, 0, transport)
			tokenEndpoint, discoveryErr := backchannel.tokenEndpoint(ctx, provider)
			party, loginErr := relyingParties.GetByProvider(ctx, provider)
			if tc.config.Verify && len(tc.config.CA) == 0 {
				var unknownCA x509.UnknownAuthorityError
				require.ErrorAs(t, discoveryErr, &unknownCA)
				require.ErrorAs(t, loginErr, &unknownCA)
				return
			}
			require.NoError(t, discoveryErr)
			require.Equal(t, server.URL+"/token", tokenEndpoint)
			require.NoError(t, loginErr)
			require.NotNil(t, party)
		})
	}
}

func TestOIDCBackchannelUsesConfiguredTransportInRegionalScope(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	backchannel := newOIDCBackchannel((*outboundtls.Policy)(nil).HTTPTransport(&http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}}), time.Minute)
	t.Cleanup(backchannel.client.CloseIdleConnections)
	transport, ok := backchannel.client.Transport.(*http.Transport)
	require.True(t, ok)
	require.Equal(t, uint16(tls.VersionTLS12), transport.TLSClientConfig.MinVersion)

	scope, err := tenancy.New(tenancy.NewID(), tenancy.NewID(), "test")
	require.NoError(t, err)
	ctx := tenancy.WithScope(t.Context(), scope)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	resp, err := backchannel.client.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	require.NoError(t, resp.Body.Close())
}
