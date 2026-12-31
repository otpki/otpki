package trust

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/revocation"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
)

// CAReader lets verification load a trusted ca without depending on its storage implementation
type CAReader interface {
	GetCertificateAuthority(context.Context, uuid.UUID) (*caPB.CertificateAuthority, error)
}

// Verify the presented certificate against the cas selected in the policy
// passing this check only proves certificate trust and does not grant enrollment access
func Verify(ctx context.Context, chain []*x509.Certificate, policy Policy, cas CAReader, now time.Time, client *http.Client) (*Identity, error) {
	// never trust the certificate chain without an explicit list of allowed cas
	if len(policy.TrustedCAIDs) == 0 || cas == nil {
		return nil, fmt.Errorf("vendor trust requires selected certificate authorities")
	}
	// the first certificate should be the client certificate we are authenticating
	if len(chain) == 0 || chain[0] == nil {
		return nil, fmt.Errorf("vendor client certificate is required")
	}
	leaf := chain[0]
	// first check that this is the right kind of certificate for this request
	if err := verifyPurpose(leaf, policy.Purpose); err != nil {
		return nil, err
	}
	// the remaining certificates help build a chain but are not trusted roots
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		if cert == nil {
			return nil, fmt.Errorf("vendor certificate chain contains a nil certificate")
		}
		intermediates.AddCert(cert)
	}
	keyUsage := x509.ExtKeyUsageClientAuth
	if policy.Purpose == SignedMessage {
		keyUsage = x509.ExtKeyUsageAny
	}
	// keep a revocation lookup error in case no trusted path succeeds
	var revocationErr error
	// try each configured ca separately rather than trusting every ca in storage
	for _, id := range policy.TrustedCAIDs {
		caID, err := uuid.Parse(id)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted vendor CA ID %q: %w", id, err)
		}
		// load the trusted ca in the current request context
		ca, err := cas.GetCertificateAuthority(ctx, caID)
		if err != nil {
			return nil, fmt.Errorf("loading trusted vendor CA %q: %w", id, err)
		}
		// only an imported external ca with a valid signing certificate is allowed
		anchor, err := trustAnchor(ca, caID)
		if err != nil {
			return nil, err
		}
		// build a fresh root pool so this attempt trusts only the selected ca
		roots := x509.NewCertPool()
		roots.AddCert(anchor)
		// check the signature chain and validity period using the supplied time
		paths, err := leaf.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: intermediates, CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{keyUsage},
		})
		if err != nil {
			continue
		}
		// a ca can produce more than one valid path so check each one
		for _, path := range paths {
			// only skip revocation when the policy explicitly turns it off
			if policy.CheckRevocation != nil && !*policy.CheckRevocation {
				return verifiedIdentity(path, policy)
			}
			// check whether any certificate in this path has been revoked
			statusErr := revocation.CheckChain(ctx, path, revocation.Options{Client: client, Now: now})
			// a known revoked certificate is never accepted
			if errors.Is(statusErr, revocation.ErrRevoked) {
				return nil, statusErr
			}
			// accept a clean status or an unavailable status when policy allows it
			// known revocation was already rejected above
			if statusErr == nil || policy.AllowUnavailableRevocation {
				return verifiedIdentity(path, policy)
			}
			// remember why revocation failed while we try other paths
			revocationErr = statusErr
		}
	}
	// a usable chain was found but its revocation status could not be accepted
	if revocationErr != nil {
		return nil, revocationErr
	}
	return nil, fmt.Errorf("vendor client certificate does not chain to a selected trusted CA")
}

// ParseCertificateArtifact accepts the X.509 formats used by stored certificates.
func ParseCertificateArtifact(artifact *caPB.CertificateAuthorityArtifact) (*x509.Certificate, error) {
	if artifact == nil {
		return nil, fmt.Errorf("certificate artifact is required")
	}
	data := artifact.Data
	switch artifact.Format {
	case "", "x509-der":
	case "x509-pem":
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, fmt.Errorf("invalid PEM certificate")
		}
		data = block.Bytes
	default:
		return nil, fmt.Errorf("unsupported certificate format %q", artifact.Format)
	}
	return x509.ParseCertificate(data)
}

// only use the ca record if it matches the requested id and is an imported external ca
func trustAnchor(ca *caPB.CertificateAuthority, id uuid.UUID) (*x509.Certificate, error) {
	if ca == nil || ca.GetIdUUID() != id || ca.Status != caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_EXTERNAL ||
		len(ca.CertificateChain) == 0 || ca.CertificateChain[0] == nil {
		return nil, fmt.Errorf("trusted vendor CA %s is not an imported external CA with a certificate", id)
	}
	// parse the stored certificate and check that it can sign other certificates
	anchor, err := ParseCertificateArtifact(ca.CertificateChain[0])
	if err != nil || !anchor.IsCA || anchor.KeyUsage != 0 && anchor.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, fmt.Errorf("trusted vendor CA %s has an invalid CA certificate", id)
	}
	return anchor, nil
}
