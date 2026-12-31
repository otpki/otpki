package api

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"

	authpb "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	clientcertpb "github.com/otpki/otpki/gen/otpki/public/auth/client_cert/v1"
	"github.com/otpki/otpki/internal/services/auth/clientcert"
	"github.com/otpki/otpki/internal/services/auth/user"
	"github.com/otpki/otpki/pkg/config"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/otpki/otpki/test/tools"
	"github.com/samber/do/v2"
	"github.com/stretchr/testify/require"
)

type Client struct {
	HTTPClient *http.Client
	BaseURL    *url.URL
	BaseURLStr string
	Port       string
	// ClientCertificate is the URL-escaped, PEM-encoded client certificate sent
	// as the X-Client-Certificate header.
	ClientCertificate string
}

func NewClient(t *testing.T, httpClient *http.Client, baseURLStr string, apps []do.Injector) *Client {
	t.Helper()
	baseURL, err := url.Parse(baseURLStr)
	tools.FatalIf(t, err)

	client := &Client{
		HTTPClient: httpClient,
		BaseURL:    baseURL,
		BaseURLStr: baseURLStr,
		Port:       baseURL.Port(),
	}
	for _, app := range apps {
		cfg := do.MustInvoke[config.Config](app)
		if cfg.App.IssuanceService && cfg.Auth.Enabled {
			return client.WithClientCertificate(MintFixtureCertificate(t, app))
		}
	}
	return client
}

// MintFixtureCertificate issues a test certificate for the realm's seed admin.
func MintFixtureCertificate(t *testing.T, app do.Injector) []byte {
	t.Helper()
	ctx := authsdk.OverrideUserPrincipal(t.Context(), authsdk.SuperAdmin)
	users := do.MustInvoke[user.Store](app)
	// Mint through the app's issuer while Keycloak remains the login authority.
	id, err := users.CreateUser(ctx, &authpb.User{Username: "test-certificate-fixture"})
	require.NoError(t, err)
	defer func() { require.NoError(t, users.DeleteUser(ctx, id)) }()
	cert, err := do.MustInvoke[clientcert.Service](app).MintClientCertificate(ctx, &clientcertpb.MintClientCertificateRequest{
		UserId: id.String(), CommonName: "admin",
	})
	require.NoError(t, err)
	return []byte(cert.GetCertificatePem())
}

func (c *Client) Get(t *testing.T, path string) (*http.Response, []byte) {
	t.Helper()
	res := c.genericRequest(t, "GET", path, nil, "")
	return c.handleResponse(t, res)
}

func (c *Client) Post(t *testing.T, path string, dataBuffer io.Reader) (*http.Response, []byte) {
	t.Helper()
	if dataBuffer == nil {
		dataBuffer = strings.NewReader("{}")
	}
	res := c.genericRequest(t, "POST", path, dataBuffer, "application/json")
	return c.handleResponse(t, res)
}

func (c *Client) PostBytes(t *testing.T, path string, body []byte) (*http.Response, []byte) {
	t.Helper()
	contentType := "application/octet-stream"
	if strings.HasPrefix(path, "/.well-known/est/") {
		contentType = "application/pkcs10"
	}
	res := c.genericRequest(t, "POST", path, bytes.NewReader(body), contentType)
	return c.handleResponse(t, res)
}

func (c *Client) Put(t *testing.T, path string, dataBuffer io.Reader) (*http.Response, []byte) {
	t.Helper()
	res := c.genericRequest(t, "PUT", path, dataBuffer, "")
	return c.handleResponse(t, res)
}

func (c *Client) Patch(t *testing.T, path string, dataBuffer io.Reader) (*http.Response, []byte) {
	t.Helper()
	res := c.genericRequest(t, "PATCH", path, dataBuffer, "application/json")
	return c.handleResponse(t, res)
}

func (c *Client) Delete(t *testing.T, path string, dataBuffer io.Reader) (*http.Response, []byte) {
	t.Helper()
	res := c.genericRequest(t, "DELETE", path, dataBuffer, "")
	return c.handleResponse(t, res)
}

func (c *Client) PostBytesWithBasicAuth(t *testing.T, path string, body []byte, user, pass string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, c.BaseURLStr+path, bytes.NewReader(body))
	tools.FatalIf(t, err)
	contentType := "application/octet-stream"
	if strings.HasPrefix(path, "/.well-known/est/") {
		contentType = "application/pkcs10"
	}
	req.Header.Set("Content-Type", contentType)
	req.SetBasicAuth(user, pass)
	res, err := c.HTTPClient.Do(req)
	tools.FatalIf(t, err)
	return c.handleResponse(t, res)
}

// WithClientCertificate returns a copy of the client that authenticates with
// the given PEM-encoded client certificate instead of the default test cert.
func (c *Client) WithClientCertificate(certPEM []byte) *Client {
	clone := *c
	// the server decodes the header with url.PathUnescape
	clone.ClientCertificate = url.PathEscape(string(certPEM))
	return &clone
}

func (c *Client) SetAuthHeaders(header interface{ Set(string, string) }) {
	if c.ClientCertificate != "" {
		header.Set("X-Client-Certificate", c.ClientCertificate)
	}
}

func (c *Client) genericRequest(t *testing.T, method string, path string, dataBuffer io.Reader, contentType string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, c.BaseURLStr+path, dataBuffer)
	tools.FatalIf(t, err)
	c.SetAuthHeaders(req.Header)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	res, err := c.HTTPClient.Do(req)
	tools.FatalIf(t, err)
	return res
}

func (c *Client) handleResponse(t *testing.T, res *http.Response) (*http.Response, []byte) {
	t.Helper()
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			t.Error(err) // fail, but not immediately
		}
	}(res.Body)
	resBytes, err := io.ReadAll(res.Body)
	tools.FatalIf(t, err)
	return res, resBytes
}

func CheckResponse(t *testing.T, resp *http.Response, data []byte, expectedStatusCode int) {
	t.Helper()
	if resp.StatusCode != expectedStatusCode {
		t.Fatalf("Expected status code to be %d: %d\t%s", expectedStatusCode, resp.StatusCode, string(data))
	}
}

// ConnectContext creates fresh metadata for one authenticated RPC.
func (c *Client) ConnectContext(ctx context.Context) context.Context {
	ctx, info := connect.NewClientContext(ctx)
	c.SetAuthHeaders(info.RequestHeader())
	return ctx
}
