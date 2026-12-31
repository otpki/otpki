package tlsclientcert

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"

	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/helpers"
	"github.com/samber/oops"
)

var (
	// PEM armor, tolerant of the whitespace/plus corruption proxies introduce
	// when they flatten or query-escape PEM into a single header line.
	pemBeginMarker = regexp.MustCompile(`-----BEGIN[\s+]+CERTIFICATE-----`)
	pemEndMarker   = regexp.MustCompile(`-----END[\s+]+CERTIFICATE-----`)
	whitespace     = regexp.MustCompile(`\s+`)
)

// ParseCertificateHeader extracts client certificates from a forwarded
// certificate header in any of the formats emitted by common TLS-terminating
// proxies. Accepted inputs:
//
//   - RFC 9440 byte sequences: ":<base64 DER>:" (optionally comma-separated)
//   - PEM, raw or URL-escaped (path or query semantics), with real newlines
//     or whitespace/tab-flattened armor
//   - Envoy XFCC: Cert="<uri-encoded PEM>" embedded in a field list
//   - bare or comma-separated base64 DER (Traefik no-delimiter form)
//
// Every candidate must survive x509.ParseCertificate, so misdetected formats
// simply fall through to the next interpretation. The returned chain is
// ordered leaf-first.
func ParseCertificateHeader(value string) ([]*x509.Certificate, error) {
	certs, err := parseCertificateHeaderValue(strings.TrimSpace(value))
	if err != nil {
		return nil, err
	}
	return helpers.NormalizeCertificateOrder(certs), nil
}

func parseCertificateHeaderValue(value string) ([]*x509.Certificate, error) {
	if value == "" {
		return nil, oops.Errorf("empty client certificate header")
	}

	// Envoy XFCC embeds the leaf as Cert="<uri-encoded PEM>" inside a
	// semicolon-separated field list.
	if _, after, ok := strings.Cut(value, `Cert="`); ok {
		rest := after
		if before, _, ok := strings.Cut(rest, `"`); ok {
			return parseCertificateHeaderValue(before)
		}
	}

	// RFC 9440: one or more comma-separated ":<base64>:" byte sequences.
	if strings.HasPrefix(value, ":") {
		return parseByteSequences(value)
	}

	// PEM, raw or escaped. Candidates are tried in order; each is validated
	// by actually parsing certificates, so a wrong decode just yields zero.
	for _, candidate := range pemCandidates(value) {
		if certs := extractPEMBlocks(candidate); len(certs) > 0 {
			return certs, nil
		}
	}

	// Traefik-style comma-separated base64 DER, or a single bare base64 DER.
	return parseBase64Segments(value)
}

func pemCandidates(value string) []string {
	candidates := []string{value}
	if !strings.ContainsAny(value, "%+") {
		return candidates
	}
	// Path-unescaping first: it turns %20/%0A back into whitespace but leaves
	// '+' alone, which stays valid inside the armor thanks to the tolerant
	// markers and inside base64 as a real character.
	if decoded, err := url.PathUnescape(value); err == nil && decoded != value {
		candidates = append(candidates, decoded)
	}
	// Query unescape additionally maps '+' to a space, recovering armor
	// written by query-style encoders.
	if decoded, err := url.QueryUnescape(value); err == nil && decoded != value {
		candidates = append(candidates, decoded)
	}
	return candidates
}

func extractPEMBlocks(value string) []*x509.Certificate {
	var certs []*x509.Certificate
	rest := value
	for {
		begin := pemBeginMarker.FindStringIndex(rest)
		if begin == nil {
			break
		}
		end := pemEndMarker.FindStringIndex(rest[begin[1]:])
		if end == nil {
			break
		}
		b64 := whitespace.ReplaceAllString(rest[begin[1]:begin[1]+end[0]], "")
		if der, err := base64.StdEncoding.DecodeString(b64); err == nil {
			if cert, err := x509.ParseCertificate(der); err == nil {
				certs = append(certs, cert)
			}
		}
		rest = rest[begin[1]+end[1]:]
	}
	return certs
}

// parseByteSequences decodes RFC 9440 list syntax: ":<b64>:[, :<b64>:...]".
func parseByteSequences(value string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for segment := range strings.SplitSeq(value, ",") {
		segment = strings.TrimSpace(segment)
		if len(segment) < 2 || !strings.HasPrefix(segment, ":") || !strings.HasSuffix(segment, ":") {
			return nil, oops.Errorf("invalid RFC 9440 byte sequence %q", segment)
		}
		der, err := decodeBase64(segment[1 : len(segment)-1])
		if err != nil {
			return nil, oops.Wrapf(err, "decoding RFC 9440 certificate")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, oops.Wrapf(err, "parsing RFC 9440 certificate")
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func parseBase64Segments(value string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for segment := range strings.SplitSeq(value, ",") {
		segment = strings.TrimSpace(segment)
		if segment == "" {
			continue
		}
		der, err := decodeBase64(segment)
		if err != nil {
			return nil, oops.Wrapf(err, "decoding certificate segment")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, oops.Wrapf(err, "parsing certificate segment")
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, oops.Errorf("no certificates found in header value")
	}
	return certs, nil
}

func decodeBase64(value string) ([]byte, error) {
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if decoded, err := encoding.DecodeString(value); err == nil {
			return decoded, nil
		}
	}
	return nil, oops.Errorf("value is not valid base64")
}

// RFC9440CertValue encodes a certificate as an RFC 9440 byte sequence
// (":<base64 DER>:") — the normalized form OTPKI forwards to OIDC providers
// for X.509 direct grants.
func RFC9440CertValue(cert *x509.Certificate) string {
	return ":" + base64.StdEncoding.EncodeToString(cert.Raw) + ":"
}

// RFC9440ChainValue encodes certificates as an RFC 9440 list of byte
// sequences, suitable for a Client-Cert-Chain style header. Certificates
// must be ordered leaf's-issuer-first.
func RFC9440ChainValue(certs []*x509.Certificate) string {
	parts := make([]string, len(certs))
	for i, cert := range certs {
		parts[i] = RFC9440CertValue(cert)
	}
	return strings.Join(parts, ",")
}
