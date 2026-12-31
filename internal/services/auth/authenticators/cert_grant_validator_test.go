package authenticators

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/internal/services/auth/group"
	"github.com/otpki/otpki/internal/services/auth/oidcprovider"
	"github.com/otpki/otpki/internal/services/auth/role"
	"github.com/otpki/otpki/internal/services/auth/user"
	"github.com/otpki/otpki/pkg/cache"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/otpki/otpki/pkg/spfy/anchor"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type fakeProviderStore struct {
	oidcprovider.Store
	providers []*authPB.OIDCProvider
}

func (f *fakeProviderStore) GetOIDCProviderList(context.Context, *queryPB.PaginationRequest) ([]*authPB.OIDCProvider, *queryPB.PaginationResponse, error) {
	return f.providers, nil, nil
}

func (f *fakeProviderStore) GetOIDCProvider(_ context.Context, id uuid.UUID) (*authPB.OIDCProvider, error) {
	for _, p := range f.providers {
		if p.GetIdUUID() == id {
			return p, nil
		}
	}
	return nil, pgx.ErrNoRows
}

type fakeUserStore struct {
	user.Store
	users map[string]*authPB.User
}

func (f *fakeUserStore) GetUserByOIDCSubjectAndIssuer(_ context.Context, sub, iss string) (*authPB.User, error) {
	if u, ok := f.users[sub+"|"+iss]; ok {
		return u, nil
	}
	return nil, pgx.ErrNoRows
}

func (f *fakeUserStore) GetUserByUsername(_ context.Context, username string) (*authPB.User, error) {
	for _, u := range f.users {
		if u.Username == username {
			return u, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (f *fakeUserStore) CreateUser(_ context.Context, u *authPB.User) (uuid.UUID, error) {
	u.Id = uuid.Must(uuid.NewV7()).String()
	f.users[u.OidcSubject+"|"+u.OidcIssuer] = u
	return u.GetIdUUID(), nil
}

func (f *fakeUserStore) GetUser(_ context.Context, id uuid.UUID) (*authPB.User, error) {
	for _, u := range f.users {
		if u.GetIdUUID() == id {
			return u, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (f *fakeUserStore) UpdateUser(_ context.Context, u *authPB.User, mask *fieldmaskpb.FieldMask) error {
	for _, existing := range f.users {
		if existing.GetIdUUID() == u.GetIdUUID() {
			for _, path := range mask.GetPaths() {
				switch path {
				case "oidc_subject":
					existing.OidcSubject = u.OidcSubject
				case "oidc_issuer":
					existing.OidcIssuer = u.OidcIssuer
				}
			}
			delete(f.users, existing.OidcSubject+"|"+existing.OidcIssuer)
			f.users[existing.OidcSubject+"|"+existing.OidcIssuer] = existing
			return nil
		}
	}
	return pgx.ErrNoRows
}

type fakeRoleStore struct{ role.Store }

func (fakeRoleStore) CreateOrGetManyOIDCRolesByNames(context.Context, []string) ([]*authPB.Role, error) {
	return nil, nil
}

func (fakeRoleStore) GetManyRolesByNames(context.Context, []string) ([]*authPB.Role, error) {
	return nil, nil
}

func (fakeRoleStore) GetManyRoles(context.Context, []uuid.UUID) ([]*authPB.Role, error) {
	return nil, nil
}

func (fakeRoleStore) GetRolePermissions(context.Context, uuid.UUID) ([]*authPB.Permission, error) {
	return nil, nil
}

type fakeGroupStore struct{ group.Store }

func (fakeGroupStore) GetManyGroups(context.Context, []uuid.UUID) ([]*authPB.Group, error) {
	return nil, nil
}

// fakeOIDCIssuer serves discovery, the token endpoint (stand-in for the
// X.509 direct grant), and introspection.
type fakeOIDCIssuer struct {
	*httptest.Server
	tokenCalls atomic.Int32
}

func newFakeOIDCIssuer(t *testing.T, username, subject string) *fakeOIDCIssuer {
	t.Helper()
	f := &fakeOIDCIssuer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 f.URL,
			"token_endpoint":         f.URL + "/token",
			"introspection_endpoint": f.URL + "/introspect",
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		f.tokenCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		// emulate Keycloak's rfc9440 x509cert-lookup: Client-Cert carries an
		// RFC 9440 byte sequence (":<base64 DER>:")
		header := r.Header.Get("Client-Cert")
		if len(header) < 2 || !strings.HasPrefix(header, ":") || !strings.HasSuffix(header, ":") {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		der, err := base64.StdEncoding.DecodeString(header[1 : len(header)-1])
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		if _, err := x509.ParseCertificate(der); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "fake-token",
			"token_type":   "Bearer",
			"expires_in":   300,
		})
	})
	mux.HandleFunc("/introspect", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active":             true,
			"sub":                subject,
			"iss":                f.URL,
			"username":           username,
			"preferred_username": username,
			"aud":                []string{"otpki-service"},
			"azp":                "otpki-service",
		})
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func testClientCertHeader(t *testing.T, cn string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return url.PathEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
}

func newTestValidator(provider *authPB.OIDCProvider, users map[string]*authPB.User) *certGrantValidator {
	return newCertGrantValidator(
		&fakeProviderStore{providers: []*authPB.OIDCProvider{provider}},
		&fakeUserStore{users: users},
		fakeGroupStore{},
		fakeRoleStore{},
		"X-Client-Certificate",
		newOIDCBackchannel(&http.Transport{}, 5*time.Minute),
		nil,
		cache.NewSlidingInMemory[*authsdk.UserPrincipal](anchor.JSONCodec[*authsdk.UserPrincipal]{}),
	)
}

func TestCertGrantValidator_ExchangesCertificate(t *testing.T) {
	issuer := newFakeOIDCIssuer(t, "alice", "sub-alice")
	provider := &authPB.OIDCProvider{
		Name:                   "test",
		IssuerUrl:              issuer.URL,
		ClientId:               "otpki-service",
		ClientSecret:           "secret",
		X509DirectGrantEnabled: true,
		CreateUnknownUsers:     true,
		CreateUnknownRoles:     true,
	}
	v := newTestValidator(provider, map[string]*authPB.User{})

	req := httptest.NewRequest(http.MethodGet, "/v1/auth/users", nil)
	req.Header.Set("X-Client-Certificate", testClientCertHeader(t, "alice"))

	principal, err := v.ValidateHTTPRequest(httptest.NewRecorder(), req)
	if err != nil {
		t.Fatalf("expected authentication to succeed: %v", err)
	}
	if principal.OIDCIdentity == nil || principal.OIDCIdentity.Username != "alice" {
		t.Fatalf("unexpected principal: %+v", principal.OIDCIdentity)
	}
	if principal.User == nil || principal.User.Username != "alice" {
		t.Fatalf("expected OIDC-mirrored user 'alice', got %+v", principal.User)
	}

	// second request with the same cert must be served from cache
	req2 := httptest.NewRequest(http.MethodGet, "/v1/auth/users", nil)
	req2.Header.Set("X-Client-Certificate", req.Header.Get("X-Client-Certificate"))
	if _, err := v.ValidateHTTPRequest(httptest.NewRecorder(), req2); err != nil {
		t.Fatalf("cached authentication failed: %v", err)
	}
	if got := issuer.tokenCalls.Load(); got != 1 {
		t.Fatalf("expected 1 token exchange, got %d", got)
	}
}

func TestCertGrantValidator_DisabledProvider(t *testing.T) {
	provider := &authPB.OIDCProvider{
		Name:                   "test",
		IssuerUrl:              "http://127.0.0.1:1",
		X509DirectGrantEnabled: false,
	}
	v := newTestValidator(provider, map[string]*authPB.User{})

	req := httptest.NewRequest(http.MethodGet, "/v1/auth/users", nil)
	req.Header.Set("X-Client-Certificate", testClientCertHeader(t, "alice"))
	if _, err := v.ValidateHTTPRequest(httptest.NewRecorder(), req); err == nil {
		t.Fatal("expected authentication to fail when no provider has x509 direct grant enabled")
	}
}
