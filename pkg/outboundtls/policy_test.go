package outboundtls

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHTTPTransportNegotiatesHTTP1AndHTTP2(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tls   bool
		http2 bool
		major int
	}{
		{name: "plain HTTP/1.1", major: 1},
		{name: "TLS HTTP/1.1", tls: true, major: 1},
		{name: "TLS HTTP/2", tls: true, http2: true, major: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			server.EnableHTTP2 = tc.http2
			if tc.tls {
				server.StartTLS()
			} else {
				server.Start()
			}
			t.Cleanup(server.Close)
			policy, err := (Config{}).Load()
			require.NoError(t, err)
			transport := policy.HTTPTransport(nil)
			t.Cleanup(transport.CloseIdleConnections)
			require.False(t, transport.Protocols.UnencryptedHTTP2())
			client := &http.Client{Transport: transport}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			require.NoError(t, err)
			res, err := client.Do(req)
			require.NoError(t, err)
			require.Equal(t, tc.major, res.ProtoMajor)
			require.NoError(t, res.Body.Close())
		})
	}
}

func TestHTTPTransportPreservesClientSettings(t *testing.T) {
	policy, err := (Config{}).Load()
	require.NoError(t, err)
	base := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 3,
	}
	transport := policy.HTTPTransport(base)
	require.NotSame(t, base, transport)
	require.Equal(t, 3, transport.MaxConnsPerHost)
	require.Equal(t, uint16(tls.VersionTLS13), transport.TLSClientConfig.MinVersion)
	require.True(t, transport.TLSClientConfig.InsecureSkipVerify)
	require.False(t, base.TLSClientConfig.InsecureSkipVerify)
}

func TestLoadRejectsInvalidTrustBundle(t *testing.T) {
	caFile := filepath.Join(t.TempDir(), "trust.pem")
	config := Config{Verify: true, CA: []string{caFile}}
	_, err := config.Load()
	require.ErrorContains(t, err, "read outbound_tls.ca entry 1")
	require.NoError(t, os.WriteFile(caFile, []byte("invalid certificate"), 0o600))
	_, err = config.Load()
	require.ErrorContains(t, err, "contains no valid PEM certificates")
	_, err = (Config{CA: []string{"-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----"}}).Load()
	require.ErrorContains(t, err, "entry 1 contains no valid PEM certificates")
}
