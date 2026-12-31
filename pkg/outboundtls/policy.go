// Package outboundtls configures server certificate verification for standalone OTPKI clients.
package outboundtls

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

type Config struct {
	Verify bool     `mapstructure:"verify"`
	CA     []string `mapstructure:"ca"` // PEM certificates or file paths, comma-separated in environment variables.
}

// Policy is loaded once per application instance and shared by its outbound clients.
type Policy struct {
	verify bool
	roots  *x509.CertPool
	pem    []byte
}

func (cfg Config) Load() (*Policy, error) {
	p := &Policy{verify: cfg.Verify}
	if len(cfg.CA) == 0 {
		return p, nil // A nil cert pool uses the system trust store.
	}

	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("load system roots for outbound TLS: %w", err)
	}
	var bundles []string
	for i, source := range cfg.CA {
		cert := []byte(source)
		if !strings.Contains(source, "-----BEGIN CERTIFICATE-----") {
			cert, err = os.ReadFile(source) // #nosec G304 -- The process operator selects the trust bundle path.
			if err != nil {
				return nil, fmt.Errorf("read outbound_tls.ca entry %d: %w", i+1, err)
			}
		}
		if !roots.AppendCertsFromPEM(cert) {
			return nil, fmt.Errorf("outbound_tls.ca entry %d contains no valid PEM certificates", i+1)
		}
		bundles = append(bundles, string(cert))
	}
	p.roots, p.pem = roots, []byte(strings.Join(bundles, "\n"))
	return p, nil
}

func (p *Policy) Verify() bool { return p != nil && p.verify }

// TLSConfig applies the standalone policy to a client configuration. Existing
// custom verification callbacks and client certificates are preserved.
func (p *Policy) TLSConfig(base *tls.Config) *tls.Config {
	if p == nil {
		return base
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if base != nil {
		cfg = base.Clone()
	}
	if cfg.RootCAs == nil && p.roots != nil {
		cfg.RootCAs = p.roots.Clone()
	} else if len(p.pem) != 0 {
		cfg.RootCAs = cfg.RootCAs.Clone()
		cfg.RootCAs.AppendCertsFromPEM(p.pem)
	}
	cfg.InsecureSkipVerify = !p.verify // #nosec G402 -- Standalone quick-start permits unverified TLS until the operator enables verification.
	return cfg
}

// HTTPProtocols enables HTTP/1.1 and HTTP/2 negotiation over TLS.
func HTTPProtocols() *http.Protocols {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	return protocols
}

// HTTPTransport preserves caller settings and applies the application's trust policy.
// With no base, it constructs an explicit HTTP/1.1 and HTTP/2 transport.
func (p *Policy) HTTPTransport(base *http.Transport) *http.Transport {
	if base == nil {
		base = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout: 30 * time.Second, KeepAlive: 30 * time.Second,
			}).DialContext,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
		}
	} else {
		base = base.Clone()
	}
	base.TLSClientConfig = p.TLSConfig(base.TLSClientConfig)
	if base.Protocols == nil {
		base.Protocols = HTTPProtocols()
	}
	return base
}
