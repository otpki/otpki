package authenticators

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/otpki/otpki/pkg/tenancy"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/internal/services/auth/oidcprovider"
	"github.com/otpki/otpki/pkg/cache"
	"github.com/zitadel/oidc/v4/pkg/client/rp"
	"github.com/zitadel/oidc/v4/pkg/oidc"
)

type relyingPartyCache struct {
	transport     http.RoundTripper
	providerStore oidcprovider.Store
	// must be in memory since rp is an internal non-serializable struct
	rps *cache.InMemory[string, rp.RelyingParty] // the key is values from the provider '{id}|{issuerUrl}|{redirectUrl}|{clientId}|{clientSecret}|{scopes}'
	ttl time.Duration
}

// ttl bounds each cached relying party. a non-positive ttl disables caching
// so every lookup rebuilds the party from discovery. the cache key carries
// the provider configuration, so edits invalidate automatically
func newRelyingPartyCache(providerStore oidcprovider.Store, store *cache.InMemory[string, rp.RelyingParty], ttl time.Duration, transport http.RoundTripper) *relyingPartyCache {
	return &relyingPartyCache{
		transport:     transport,
		providerStore: providerStore,
		rps:           store,
		ttl:           ttl,
	}
}

func (c *relyingPartyCache) GetByProviderID(ctx context.Context, providerID uuid.UUID) (rp.RelyingParty, error) {
	provider, err := c.providerStore.GetOIDCProvider(ctx, providerID)
	if err != nil {
		return nil, err
	}
	return c.GetByProvider(ctx, provider)
}

func (c *relyingPartyCache) GetByProvider(ctx context.Context, provider *authPB.OIDCProvider) (rp.RelyingParty, error) {
	if c.ttl > 0 {
		if existing, ok := c.rps.Get(scopedProviderCacheKey(ctx, provider)); ok && existing != nil {
			return existing, nil
		}
	}

	// use PKCE if supported by discovery (recommended even for confidential clients)
	newRP, err := rp.NewRelyingPartyOIDC(
		ctx,
		provider.IssuerUrl,
		provider.ClientId,
		provider.ClientSecret,
		provider.RedirectUrl,
		provider.Scopes,
		rp.WithPKCEFromDiscovery(loginCookieHandler),
		rp.WithSigningAlgsFromDiscovery(),
		rp.WithHTTPClient(&http.Client{Timeout: 30 * time.Second, Transport: c.transport}),
		rp.WithCustomDiscoveryUrl(getDiscoveryURL(provider)),
		// rp.WithVerifierOpts(rp.WithIssuedAtOffset(provider.MaxSkew.AsDuration())),
	)
	if err != nil {
		return nil, err
	}

	if c.ttl > 0 {
		c.rps.Put(scopedProviderCacheKey(ctx, provider), newRP, c.ttl)
	}
	return newRP, nil
}

func calculateCacheKey(provider *authPB.OIDCProvider) string {
	raw := provider.GetIdUUID().String() + "|" + provider.IssuerUrl + "|" + provider.BackchannelUrl + "|" + provider.RedirectUrl + "|" +
		provider.ClientId + "|" + provider.ClientSecret + "|" + strings.Join(provider.Scopes, "|")
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func scopedProviderCacheKey(ctx context.Context, provider *authPB.OIDCProvider) string {
	return tenancy.OrStandalone(ctx).CacheKey(calculateCacheKey(provider))
}

func getDiscoveryURL(provider *authPB.OIDCProvider) string {
	if provider.BackchannelUrl == "" {
		return ""
	}
	return strings.TrimSuffix(provider.BackchannelUrl, "/") + oidc.DiscoveryEndpoint
}
