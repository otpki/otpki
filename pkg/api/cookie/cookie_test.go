package cookie

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/securecookie"
	"github.com/stretchr/testify/require"
)

func TestCookiePoliciesAcrossIssuancePaths(t *testing.T) {
	hashKey := bytes.Repeat([]byte{0x42}, 32)
	encryptKey := bytes.Repeat([]byte{0x24}, 32)
	for _, requestAware := range []bool{false, true} {
		for _, policy := range []struct {
			name   string
			opts   []Option
			secure bool
			site   http.SameSite
		}{
			{"defaults", nil, true, http.SameSiteLaxMode},
			{"strict", []Option{WithSameSite(http.SameSiteStrictMode)}, true, http.SameSiteStrictMode},
			{"explicit plain HTTP", []Option{WithUnsecure()}, false, http.SameSiteLaxMode},
		} {
			t.Run(fmt.Sprintf("requestAware=%t/%s", requestAware, policy.name), func(t *testing.T) {
				opts := append([]Option{WithDomain("example.com"), WithPath("/auth"), WithMaxAge(3600)}, policy.opts...)
				var handler *Handler
				if requestAware {
					codec := securecookie.New(hashKey, encryptKey)
					handler = NewRequestAwareCookieHandler(func(*http.Request) (*securecookie.SecureCookie, error) {
						return codec, nil
					}, opts...)
				} else {
					handler = NewCookieHandler(hashKey, encryptKey, opts...)
				}
				req := httptest.NewRequest(http.MethodGet, "https://example.com/auth", nil)
				var issued *http.Cookie
				var err error
				if requestAware {
					issued, err = handler.CreateSecureCookie(req, "session", "session value")
				} else {
					issued, err = handler.CreateCookie("session", "session value")
				}
				require.NoError(t, err)
				deleted, err := handler.CreateBadCookie("session")
				require.NoError(t, err)
				for _, tc := range []struct {
					name   string
					cookie *http.Cookie
					delete bool
				}{
					{"create", issued, false},
					{"reissue", handler.ReissueCookie("session", issued.Value), false},
					{"delete", deleted, true},
				} {
					t.Run(tc.name, func(t *testing.T) {
						recorder := httptest.NewRecorder()
						http.SetCookie(recorder, tc.cookie)
						cookies := recorder.Result().Cookies()
						require.Len(t, cookies, 1)
						got := cookies[0]
						require.Equal(t, "session", got.Name)
						require.Equal(t, "example.com", got.Domain)
						require.Equal(t, "/auth", got.Path)
						require.True(t, got.HttpOnly)
						require.Equal(t, policy.secure, got.Secure)
						require.Equal(t, policy.site, got.SameSite)
						if tc.delete {
							require.Equal(t, -1, got.MaxAge)
							require.Empty(t, got.Value)
							return
						}
						require.Equal(t, 3600, got.MaxAge)
						require.Equal(t, issued.Value, got.Value)
						checkReq := httptest.NewRequest(http.MethodGet, "https://example.com/auth", nil)
						checkReq.AddCookie(got)
						value, err := handler.CheckCookie(checkReq, "session")
						require.NoError(t, err)
						require.Equal(t, "session value", value)
					})
				}
			})
		}
	}
}
