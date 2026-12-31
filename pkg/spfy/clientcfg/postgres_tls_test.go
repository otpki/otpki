package clientcfg

import (
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/otpki/otpki/pkg/outboundtls"
	"github.com/stretchr/testify/require"
)

func TestStandalonePostgresTLS(t *testing.T) {
	quickStart, err := (outboundtls.Config{}).Load()
	require.NoError(t, err)
	strict, err := (outboundtls.Config{Verify: true}).Load()
	require.NoError(t, err)

	for _, test := range []struct {
		name   string
		mode   string
		policy *outboundtls.Policy
		verify bool
	}{
		{name: "quick start", mode: "prefer", policy: quickStart},
		{name: "quick start preserves verify-full", mode: "verify-full", policy: quickStart, verify: true},
		{name: "strict removes plaintext fallback", mode: "prefer", policy: strict, verify: true},
		{name: "strict removes plaintext first attempt", mode: "allow", policy: strict, verify: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			conn, err := pgx.ParseConfig("host=first.example,second.example sslmode=" + test.mode)
			require.NoError(t, err)
			require.NoError(t, configurePostgresTLS(test.policy, conn, nil))
			require.Equal(t, "first.example", conn.Host)
			require.Equal(t, conn.Host, conn.TLSConfig.ServerName)
			require.Equal(t, test.verify, !conn.TLSConfig.InsecureSkipVerify)
			if test.policy.Verify() {
				require.Len(t, conn.Fallbacks, 1)
				require.Equal(t, "second.example", conn.Fallbacks[0].TLSConfig.ServerName)
				require.False(t, conn.Fallbacks[0].TLSConfig.InsecureSkipVerify)
			}
		})
	}
}
