package api

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

type ProxyTarget struct {
	// Target is the backend server URL that requests will be proxied to.
	Target string

	// Patterns are net/http ServeMux patterns.
	// Examples:
	//	"/"
	//	"/v1/issuance/certificate-authorities"
	//	"/v1/issuance/certificate-authorities/{ca_id}/revocation-list"
	// multiple targets may register the same pattern. Those targets are used
	// as a round-robin pool for that pattern.
	Patterns []string
}

func StartTLSProxy(t *testing.T, targets ...ProxyTarget) *httptest.Server {
	t.Helper()

	if len(targets) == 0 {
		t.Fatal("startTLSProxy requires at least one target")
	}

	newH2CProxy := func(target string) *httputil.ReverseProxy {
		targetURL, err := url.Parse(target)
		require.NoError(t, err)

		rp := httputil.NewSingleHostReverseProxy(targetURL)

		tr := &http.Transport{}
		tr.Protocols = new(http.Protocols)
		tr.Protocols.SetUnencryptedHTTP2(true)
		tr.Protocols.SetHTTP2(true)

		rp.Transport = tr
		return rp
	}

	type route struct {
		proxies []*httputil.ReverseProxy
		next    atomic.Uint64
	}

	router := http.NewServeMux()
	routesByPattern := map[string]*route{}

	register := func(pattern string, rt *route) {
		router.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			// deterministic round-robin if the path matches
			i := rt.next.Add(1) - 1
			proxy := rt.proxies[int(i)%len(rt.proxies)]
			proxy.ServeHTTP(w, r)
		})
	}

	for _, target := range targets {
		proxy := newH2CProxy(target.Target)

		for _, pattern := range target.Patterns {
			if pattern == "" {
				t.Fatal("proxy target pattern must not be empty")
			}

			if existing, ok := routesByPattern[pattern]; ok {
				existing.proxies = append(existing.proxies, proxy)
				continue
			}

			rt := &route{
				proxies: []*httputil.ReverseProxy{proxy},
			}
			routesByPattern[pattern] = rt
			register(pattern, rt)
		}
	}

	proxy := httptest.NewUnstartedServer(router)
	proxy.EnableHTTP2 = true
	proxy.StartTLS()
	t.Cleanup(proxy.Close)
	return proxy
}
