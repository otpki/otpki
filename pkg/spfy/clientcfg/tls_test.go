package clientcfg

import (
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBuildTLSConfigTrustPolicy(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))
	for _, tc := range []struct {
		name string
		cfg  TLSConfig
		err  string
	}{
		{name: "default rejects unknown CA", cfg: TLSConfig{Enabled: true}, err: "authority"},
		{name: "configured CA is trusted", cfg: TLSConfig{Enabled: true, CAFile: caFile}},
		{name: "configured CA still checks hostname", cfg: TLSConfig{Enabled: true, CAFile: caFile, ServerName: "wrong.example"}, err: "hostname"},
		{name: "explicit verification bypass", cfg: TLSConfig{Enabled: true, InsecureSkipVerify: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, err := BuildTLSConfig(&tc.cfg)
			require.NoError(t, err)
			require.NotNil(t, config)
			require.Equal(t, tc.cfg.InsecureSkipVerify, config.InsecureSkipVerify)
			transport := &http.Transport{TLSClientConfig: config}
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			require.NoError(t, err)
			resp, err := client.Do(req)
			if tc.err != "" {
				require.Error(t, err)
				if tc.err == "authority" {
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
