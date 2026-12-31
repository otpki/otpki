package tlsclientcert

import (
	"context"
	"net/http"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/log"
)

type tlsClientCertCtxKey struct{}

const DefaultClientCertificateHeader = "x-client-certificate"

// GetPeerCertificatesFromContext retrieves peer certificates from the context
func GetPeerCertificatesFromContext(ctx context.Context) []*x509.Certificate {
	value := ctx.Value(tlsClientCertCtxKey{})
	if value == nil {
		return nil
	}
	if certs, ok := value.([]*x509.Certificate); ok {
		return certs
	}
	return nil
}

// WithTLSClientCerts is an HTTP middleware that extracts TLS client certificates
// and adds them to the request context
func WithTLSClientCerts(next http.Handler, log log.Logger, clientCertHeader string) http.Handler {
	if clientCertHeader == "" {
		clientCertHeader = DefaultClientCertificateHeader
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peerCerts := extractCertsFromHeader(r, log, clientCertHeader)

		if len(peerCerts) > 0 {
			// Store the certificates in the context
			ctx := context.WithValue(r.Context(), tlsClientCertCtxKey{}, peerCerts)
			log.Debug().Msgf("Found %d client certificates from %s, adding to context", len(peerCerts), clientCertHeader)

			// Continue with the enhanced context
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// No certificates found, continue normally
		next.ServeHTTP(w, r)
	})
}

func extractCertsFromHeader(r *http.Request, log log.Logger, clientCertHeader string) []*x509.Certificate {
	headerValue := r.Header.Get(clientCertHeader)
	if headerValue == "" {
		return nil
	}

	certs, err := ParseCertificateHeader(headerValue)
	if err != nil {
		log.Warn().Err(err).Msgf("Failed to parse %s header", clientCertHeader)
		return nil
	}

	return certs
}

// WithVerifiedPeerCertificates carries certificates from an authenticated
// transport "adapter" (like brski). it does not authenticate headers or establish possession.
func WithVerifiedPeerCertificates(ctx context.Context, certs []*x509.Certificate) context.Context {
	return context.WithValue(ctx, tlsClientCertCtxKey{}, append([]*x509.Certificate(nil), certs...))
}
