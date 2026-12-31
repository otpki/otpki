package container

import (
	"net/http"
	"testing"

	"github.com/otpki/otpki/pkg/outboundtls"
	"github.com/samber/do/v2"
	"github.com/stretchr/testify/require"
)

func TestOutboundTLSFromDI(t *testing.T) {
	t.Setenv("OTPKI_OTEL_ENABLED", "false")
	for _, verify := range []string{"false", "true"} {
		t.Run(verify, func(t *testing.T) {
			t.Setenv("OTPKI_OUTBOUND_TLS_VERIFY", verify)
			c := New()
			t.Cleanup(func() { _ = c.Shutdown() })

			policy, err := do.Invoke[*outboundtls.Policy](c.Injector)
			require.NoError(t, err)
			require.NotNil(t, policy)
			require.Equal(t, verify == "true", policy.Verify())
			transport := do.MustInvoke[*http.Transport](c.Injector)
			require.Same(t, transport, do.MustInvoke[http.RoundTripper](c.Injector))
			require.Equal(t, verify != "true", transport.TLSClientConfig.InsecureSkipVerify)
			require.True(t, transport.Protocols.HTTP1())
			require.True(t, transport.Protocols.HTTP2())
			require.False(t, transport.Protocols.UnencryptedHTTP2())
		})
	}
}
