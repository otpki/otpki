// Package tlspolicy provides shared TLS verification checks for client tests.
package tlspolicy

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// CheckVerification exercises default trust, hostname checks and explicit bypass
// using the caller's TLS builder against a local self-signed test endpoint.
func CheckVerification(t *testing.T, build func(*testing.T, string, bool) *tls.Config) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	u, err := url.Parse(server.URL)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	for _, tc := range []struct {
		name   string
		host   string
		bypass bool
		roots  *x509.CertPool
		fail   string
	}{
		{name: "default rejects unknown CA", host: u.Hostname(), fail: "authority"},
		{name: "trusted peer accepted", host: u.Hostname(), roots: pool},
		{name: "hostname checked", host: "wrong.example", roots: pool, fail: "hostname"},
		{name: "explicit bypass retained", host: u.Hostname(), bypass: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := build(t, tc.host, tc.bypass)
			require.NotNil(t, config)
			require.Equal(t, tc.bypass, config.InsecureSkipVerify)
			require.Equal(t, tc.host, config.ServerName)
			config.RootCAs = tc.roots
			transport := &http.Transport{TLSClientConfig: config}
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			require.NoError(t, err)
			resp, err := client.Do(req)
			if tc.fail != "" {
				if tc.fail == "authority" {
					var unknownCA x509.UnknownAuthorityError
					require.ErrorAs(t, err, &unknownCA)
				} else {
					var wrongHost x509.HostnameError
					require.ErrorAs(t, err, &wrongHost)
				}
				return
			}
			require.NoError(t, err)
			require.Equal(t, http.StatusNoContent, resp.StatusCode)
			require.NoError(t, resp.Body.Close())
		})
	}
}
