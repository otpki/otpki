package authenticators

import (
	"context"
	"net/http"
	"time"

	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/pkg/cache"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/samber/oops"
	"github.com/zitadel/oidc/v4/pkg/client"
	"github.com/zitadel/oidc/v4/pkg/client/rs"
)

// oidcBackchannel shares provider discovery results (resource server +
// token endpoint) between the bearer token validator and the session
// validator's refresh path. entries are keyed by provider configuration so
// edits invalidate automatically, and bounded by ttl so a removed provider
// cannot leave orphaned entries forever.
type oidcBackchannel struct {
	client          *http.Client
	resourceServers *cache.InMemory[string, rs.ResourceServer]
	tokenEndpoints  *cache.InMemory[string, string]
	ttl             time.Duration
}

// ttl bounds cached discovery state. a non-positive ttl disables caching so
// every call hits the provider
func newOIDCBackchannel(transport http.RoundTripper, ttl time.Duration) *oidcBackchannel {
	return &oidcBackchannel{
		client: &http.Client{
			Timeout:   30 * time.Second,
			Transport: transport,
		},
		resourceServers: cache.NewInMemoryMap[string, rs.ResourceServer](),
		tokenEndpoints:  cache.NewInMemoryMap[string, string](),
		ttl:             ttl,
	}
}

func (b *oidcBackchannel) resourceServer(ctx context.Context, provider *authPB.OIDCProvider) (rs.ResourceServer, error) {
	cacheKey := scopedProviderCacheKey(ctx, provider)
	if existing, ok := b.resourceServers.Get(cacheKey); ok {
		return existing, nil
	}
	// discover once and pin the endpoints. getDiscoveryURL yields the
	// backchannel address when configured, and the lib otherwise falls
	// back to issuer_url, so both cases share one path
	discoveryConfiguration, err := client.Discover(ctx, provider.IssuerUrl, b.client, getDiscoveryURL(provider))
	if err != nil {
		return nil, err
	}
	rss, err := rs.NewResourceServerClientCredentials(ctx, provider.IssuerUrl, provider.ClientId, provider.ClientSecret,
		rs.WithClient(b.client),
		rs.WithStaticEndpoints(discoveryConfiguration.TokenEndpoint, discoveryConfiguration.IntrospectionEndpoint))
	if err != nil {
		return nil, err
	}
	if b.ttl > 0 {
		b.resourceServers.Put(cacheKey, rss, b.ttl)
	}
	return rss, nil
}

func (b *oidcBackchannel) tokenEndpoint(ctx context.Context, provider *authPB.OIDCProvider) (string, error) {
	cacheKey := scopedProviderCacheKey(ctx, provider)
	if existing, ok := b.tokenEndpoints.Get(cacheKey); ok {
		return existing, nil
	}
	discoveryConfiguration, err := client.Discover(ctx, provider.IssuerUrl, b.client, getDiscoveryURL(provider))
	if err != nil {
		return "", err
	}
	if discoveryConfiguration.TokenEndpoint == "" {
		return "", oopsie.In(authsdk.ServiceName).New(ctx, "OIDC discovery did not return a token endpoint")
	}
	if b.ttl > 0 {
		b.tokenEndpoints.Put(cacheKey, discoveryConfiguration.TokenEndpoint, b.ttl)
	}
	return discoveryConfiguration.TokenEndpoint, nil
}

// introspectToken introspects an access token at the provider's introspection
// endpoint and normalizes/validates the claims.
func introspectToken(ctx context.Context, resourceServer rs.ResourceServer, token string) (*tokenClaims, error) {
	resp, err := rs.Introspect[*tokenClaims](ctx, resourceServer, token)
	if err != nil || resp == nil || !resp.Active {
		return nil, oops.Join(oopsie.In(authsdk.ServiceName).New(ctx, "token is inactive or issuer is unknown"), authsdk.ErrUnauthenticated)
	}
	resp.normalize()
	if err := resp.Validate(); err != nil {
		return nil, err
	}
	return resp, nil
}
