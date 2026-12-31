package authenticators

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/otpki/otpki/pkg/config"
)

func TestLoginOrigin(t *testing.T) {
	tests := []struct {
		name         string
		host         string
		raw          string
		wantRedirect string
		wantOrigin   string
		wantOK       bool
	}{
		{
			name:         "same host accepted",
			host:         "es.example.localhost",
			raw:          "https://es.example.localhost/auth/callback",
			wantRedirect: "https://es.example.localhost/auth/callback",
			wantOrigin:   "https://es.example.localhost",
			wantOK:       true,
		},
		{
			name:         "path prefix carried into origin",
			host:         "example.localhost",
			raw:          "https://example.localhost/es/auth/callback",
			wantRedirect: "https://example.localhost/es/auth/callback",
			wantOrigin:   "https://example.localhost/es",
			wantOK:       true,
		},
		{
			name:         "matching explicit port accepted",
			host:         "localhost:5173",
			raw:          "https://localhost:5173/auth/callback",
			wantRedirect: "https://localhost:5173/auth/callback",
			wantOrigin:   "https://localhost:5173",
			wantOK:       true,
		},
		{
			name: "different host rejected",
			host: "es.example.localhost",
			raw:  "https://evil.example.com/auth/callback",
		},
		{
			name: "sibling subdomain rejected",
			host: "es.example.localhost",
			raw:  "https://vs.example.localhost/auth/callback",
		},
		{
			name: "param port without request port rejected",
			host: "es.example.localhost",
			raw:  "https://es.example.localhost:8443/auth/callback",
		},
		{
			name: "request port without param port rejected",
			host: "es.example.localhost:8443",
			raw:  "https://es.example.localhost/auth/callback",
		},
		{
			name: "relative rejected",
			host: "es.example.localhost",
			raw:  "/auth/callback",
		},
		{
			name: "non-http scheme rejected",
			host: "es.example.localhost",
			raw:  "javascript:alert(1)",
		},
		{
			name: "missing callback path rejected",
			host: "es.example.localhost",
			raw:  "https://es.example.localhost/other/path",
		},
		{
			name: "path suffix lookalike rejected",
			host: "es.example.localhost",
			raw:  "https://es.example.localhost/auth/callbackextra",
		},
		{
			name: "malformed rejected",
			host: "es.example.localhost",
			raw:  "ht!tp://[::1",
		},
		{name: "userinfo rejected", host: "es.example.localhost", raw: "https://user:password@es.example.localhost/auth/callback"},
		{name: "query rejected", host: "es.example.localhost", raw: "https://es.example.localhost/auth/callback?x=y"},
		{name: "fragment rejected", host: "es.example.localhost", raw: "https://es.example.localhost/auth/callback#fragment"},
		{name: "encoded path rejected", host: "es.example.localhost", raw: "https://es.example.localhost/%61uth/callback"},
		{
			name: "empty rejected",
			host: "es.example.localhost",
			raw:  "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := http.NewRequest(http.MethodGet, "https://x/auth/login/internal", nil)
			r.Host = tc.host
			target, ok := loginOrigin(r, tc.raw)
			if ok != tc.wantOK {
				t.Fatalf("loginOrigin(%q) ok = %v, want %v", tc.raw, ok, tc.wantOK)
			}
			if target.redirectURI != tc.wantRedirect || target.origin != tc.wantOrigin {
				t.Errorf("loginOrigin(%q) = (%q, %q), want (%q, %q)",
					tc.raw, target.redirectURI, target.origin, tc.wantRedirect, tc.wantOrigin)
			}
		})
	}
}

func TestResolveURL(t *testing.T) {
	tests := []struct {
		name       string
		configured string
		origin     string
		want       string
	}{
		{
			name:       "relative path joins origin",
			configured: "/auth/login/internal",
			origin:     "https://es.example.localhost",
			want:       "https://es.example.localhost/auth/login/internal",
		},
		{
			name:       "relative path joins prefixed origin",
			configured: "/auth/login/internal",
			origin:     "https://example.localhost/vs",
			want:       "https://example.localhost/vs/auth/login/internal",
		},
		{
			name:       "absolute configured used as-is",
			configured: "https://idp.example.com/logout/done",
			origin:     "https://es.example.localhost",
			want:       "https://idp.example.com/logout/done",
		},
		{
			name:       "empty origin yields relative path",
			configured: "/auth/login/internal",
			origin:     "",
			want:       "/auth/login/internal",
		},
		{
			name:       "query preserved",
			configured: "/auth/login/internal?next=/settings",
			origin:     "https://es.example.localhost",
			want:       "https://es.example.localhost/auth/login/internal?next=/settings",
		},
		{
			name:       "empty configured stays empty",
			configured: "",
			origin:     "https://es.example.localhost",
			want:       "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveURL(tc.configured, tc.origin); got != tc.want {
				t.Errorf("resolveURL(%q, %q) = %q, want %q",
					tc.configured, tc.origin, got, tc.want)
			}
		})
	}
}

func TestAuthError(t *testing.T) {
	tests := []struct {
		name     string
		origin   string
		code     string
		returnTo string
		want     string
	}{
		{
			name:   "bare host",
			origin: "https://example.localhost",
			code:   "auth_failed",
			want:   "https://example.localhost/ui/login?error=auth_failed",
		},
		{
			name:     "prefixed origin keeps prefix",
			origin:   "https://example.localhost/es",
			code:     "provider_not_found",
			returnTo: "/es/ui/work-items",
			want:     "https://example.localhost/es/ui/login?error=provider_not_found&returnTo=%2Fes%2Fui%2Fwork-items",
		},
		{
			name: "missing origin stays relative",
			code: "not_authenticated",
			want: "/ui/login?error=not_authenticated",
		},
		{
			name:     "returnTo escaped",
			origin:   "https://es.example.localhost",
			code:     "session_expired",
			returnTo: "/ui/settings?tab=keys&lang=en",
			want:     "https://es.example.localhost/ui/login?error=session_expired&returnTo=%2Fui%2Fsettings%3Ftab%3Dkeys%26lang%3Den",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "https://example.localhost/auth/callback", nil)
			w := httptest.NewRecorder()
			authError(w, r, tc.origin, tc.code, tc.returnTo)
			if w.Code != http.StatusFound {
				t.Fatalf("status = %d, want %d", w.Code, http.StatusFound)
			}
			if got := w.Header().Get("Location"); got != tc.want {
				t.Errorf("Location = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSessionCookieChunking(t *testing.T) {
	initCookieSecrets(config.DefaultConfig(), nil)

	small := "small-payload"
	large := strings.Repeat("a", sessionCookieChunkSize*3+123) // forces 4 chunks

	writeAndRead := func(t *testing.T, payload string, present []*http.Cookie) []*http.Cookie {
		t.Helper()
		w := httptest.NewRequest(http.MethodGet, "/", nil)
		for _, c := range present {
			w.AddCookie(c)
		}
		cookies, err := writeSessionCookies(w, payload)
		if err != nil {
			t.Fatalf("writeSessionCookies: %v", err)
		}
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		var carried []*http.Cookie
		for _, c := range cookies {
			if c.MaxAge < 0 {
				continue // tombstone
			}
			carried = append(carried, c)
			r.AddCookie(c)
		}
		got, err := readSessionPayload(r)
		if err != nil {
			t.Fatalf("readSessionPayload: %v", err)
		}
		if got != payload {
			t.Fatalf("round-trip mismatch: %d bytes out, %d back", len(payload), len(got))
		}
		return carried
	}

	t.Run("single cookie", func(t *testing.T) {
		carried := writeAndRead(t, small, nil)
		if len(carried) != 1 {
			t.Fatalf("expected 1 cookie, got %d", len(carried))
		}
	})

	t.Run("chunked round trip", func(t *testing.T) {
		carried := writeAndRead(t, large, nil)
		if len(carried) != 5 { // marker + 4 chunks
			t.Fatalf("expected 5 cookies, got %d", len(carried))
		}
	})

	t.Run("missing chunk fails", func(t *testing.T) {
		w := httptest.NewRequest(http.MethodGet, "/", nil)
		cookies, err := writeSessionCookies(w, large)
		if err != nil {
			t.Fatalf("writeSessionCookies: %v", err)
		}
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		for _, c := range cookies {
			if c.Name == sessionChunkCookieName(2) {
				continue
			}
			r.AddCookie(c)
		}
		if _, err := readSessionPayload(r); err == nil {
			t.Fatal("expected error for missing chunk")
		}
	})

	t.Run("shrinking expires stale chunks", func(t *testing.T) {
		w := httptest.NewRequest(http.MethodGet, "/", nil)
		old, err := writeSessionCookies(w, large)
		if err != nil {
			t.Fatalf("writeSessionCookies: %v", err)
		}
		// rewrite a small payload while the browser still carries the old chunks
		carried := writeAndRead(t, small, old)
		if len(carried) != 1 {
			t.Fatalf("expected 1 carried cookie, got %d", len(carried))
		}
	})
}

func TestSessionPayload(t *testing.T) {
	initCookieSecrets(config.DefaultConfig(), nil)

	t.Run("refresh token only round trip", func(t *testing.T) {
		sealed, err := sealSessionPayload(&sessionPayload{
			ProviderID:   uuid.New(),
			RefreshToken: "rt-value",
			Origin:       "https://es.example.localhost",
			IssuedAt:     time.Now().Truncate(time.Second),
		})
		if err != nil {
			t.Fatalf("sealSessionPayload: %v", err)
		}
		got, err := openSessionPayload(sealed)
		if err != nil {
			t.Fatalf("openSessionPayload: %v", err)
		}
		if got.RefreshToken != "rt-value" || got.AccessToken != "" || got.IDToken != "" {
			t.Fatalf("unexpected payload: %+v", got)
		}
	})

	t.Run("no tokens rejected", func(t *testing.T) {
		sealed, err := sealSessionPayload(&sessionPayload{ProviderID: uuid.New(), IssuedAt: time.Now()})
		if err != nil {
			t.Fatalf("sealSessionPayload: %v", err)
		}
		if _, err := openSessionPayload(sealed); err == nil {
			t.Fatal("expected error for tokenless payload")
		}
	})
}
