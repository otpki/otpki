package cookie

import (
	"errors"
	"net/http"

	"github.com/gorilla/securecookie"
)

type Handler struct {
	securecookie     *securecookie.SecureCookie
	secureCookieFunc func(r *http.Request) (*securecookie.SecureCookie, error)
	secureOnly       bool
	sameSite         http.SameSite
	maxAge           int
	domain           string
	path             string
}

func NewCookieHandler(hashKey, encryptKey []byte, opts ...Option) *Handler {
	c := &Handler{
		securecookie: securecookie.New(hashKey, encryptKey),
		secureOnly:   true,
		sameSite:     http.SameSiteLaxMode,
		path:         "/",
	}

	for _, opt := range opts {
		opt(c)
	}
	return c
}

func NewRequestAwareCookieHandler(secureCookieFunc func(r *http.Request) (*securecookie.SecureCookie, error), opts ...Option) *Handler {
	c := &Handler{
		secureCookieFunc: secureCookieFunc,
		secureOnly:       true,
		sameSite:         http.SameSiteLaxMode,
		path:             "/",
	}

	for _, opt := range opts {
		opt(c)
	}

	return c
}

type Option func(*Handler)

func WithUnsecure() Option {
	return func(c *Handler) {
		c.secureOnly = false
	}
}

func WithSameSite(sameSite http.SameSite) Option {
	return func(c *Handler) {
		c.sameSite = sameSite
	}
}

func WithMaxAge(maxAge int) Option {
	return func(c *Handler) {
		c.maxAge = maxAge
		if c.IsRequestAware() {
			return
		}

		c.securecookie.MaxAge(maxAge)
	}
}

func WithDomain(domain string) Option {
	return func(c *Handler) {
		c.domain = domain
	}
}

func WithPath(path string) Option {
	return func(c *Handler) {
		c.path = path
	}
}

func (c *Handler) CheckCookie(r *http.Request, name string) (string, error) {
	cookie, err := r.Cookie(name)
	if err != nil {
		return "", err
	}

	secureCookie := c.securecookie
	if c.IsRequestAware() {
		secureCookie, err = c.secureCookieFunc(r)
		if err != nil {
			return "", err
		}
	}

	var value string
	if err := secureCookie.Decode(name, cookie.Value, &value); err != nil {
		return "", err
	}

	return value, nil
}

func (c *Handler) CheckQueryCookie(r *http.Request, name string) (string, error) {
	value, err := c.CheckCookie(r, name)
	if err != nil {
		return "", err
	}
	if value != r.FormValue(name) {
		return "", errors.New(name + " does not compare")
	}
	return value, nil
}

func (c *Handler) CreateCookie(name, value string) (*http.Cookie, error) {
	encoded, err := c.securecookie.Encode(name, value)
	if err != nil {
		return nil, err
	}
	return c.newCookie(name, encoded, c.maxAge), nil
}

func (c *Handler) CreateBadCookie(name string) (*http.Cookie, error) {
	return c.newCookie(name, "", -1), nil
}

func (c *Handler) CreateSecureCookie(r *http.Request, name, value string) (*http.Cookie, error) {
	secureCookie, err := c.secureCookieFunc(r)
	if err != nil {
		return nil, err
	}

	encoded, err := secureCookie.Encode(name, value)
	if err != nil {
		return nil, err
	}
	return c.newCookie(name, encoded, c.maxAge), nil
}

// ReissueCookie re-sends an already-encoded cookie value with this handler's
// attributes. unlike CreateCookie it performs no cryptography, the caller
// must only pass values previously produced by Encode/CreateCookie
func (c *Handler) ReissueCookie(name, rawValue string) *http.Cookie {
	return c.newCookie(name, rawValue, c.maxAge)
}

func (c *Handler) newCookie(name, value string, maxAge int) *http.Cookie {
	// #nosec G124 -- Constructors set secure defaults; options support HTTP and cross-site deployments.
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Domain:   c.domain,
		Path:     c.path,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   c.secureOnly,
		SameSite: c.sameSite,
	}
}

func (c *Handler) SetCookie(w http.ResponseWriter, name, value string) error {
	if c.IsRequestAware() {
		return errors.New("cookie handler is request aware")
	}

	cookie, err := c.CreateCookie(name, value)
	if err != nil {
		return err
	}

	http.SetCookie(w, cookie)
	return nil
}

func (c *Handler) SetRequestAwareCookie(r *http.Request, w http.ResponseWriter, name string, value string) error {
	if !c.IsRequestAware() {
		return errors.New("cookie handler is not request aware")
	}

	cookie, err := c.CreateSecureCookie(r, name, value)
	if err != nil {
		return err
	}

	http.SetCookie(w, cookie)
	return nil
}

func (c *Handler) DeleteCookie(w http.ResponseWriter, name string) {
	cookie, _ := c.CreateBadCookie(name)
	http.SetCookie(w, cookie)
}

func (c *Handler) IsRequestAware() bool {
	return c.secureCookieFunc != nil
}
