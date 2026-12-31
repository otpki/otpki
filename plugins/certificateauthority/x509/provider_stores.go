package x509

import (
	"context"

	"github.com/google/uuid"
	certificate_extensionv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_extension/v1"
	extended_key_usagev1 "github.com/otpki/otpki/gen/otpki/common/core/extended_key_usage/v1"
)

// CertificateExtensionStore resolves custom certificate extensions from a
// persistent store. The full certificateextension.Store interface satisfies it.
type CertificateExtensionStore interface {
	GetCustomCertificateExtensions(ctx context.Context, ids []uuid.UUID) ([]*certificate_extensionv1.CustomCertificateExtension, error)
}

// ExtendedKeyUsageStore resolves custom extended key usages from a persistent
// store. The full extendedkeyusage.Store interface satisfies it.
type ExtendedKeyUsageStore interface {
	GetCustomExtendedKeyUsages(ctx context.Context, ids []uuid.UUID) ([]*extended_key_usagev1.CustomExtKeyUsage, error)
}

func (p *Provider) resolveCertificateExtensions(ctx context.Context, ids []string) ([]*certificate_extensionv1.CustomCertificateExtension, error) {
	if p.certExts == nil {
		if len(ids) > 0 {
			return nil, x509Err.Errorf(ctx, "certificate extension store not available")
		}
		return nil, nil
	}
	uuids, err := parseUUIDs(ids)
	if err != nil {
		return nil, err
	}
	return p.certExts.GetCustomCertificateExtensions(ctx, uuids)
}

func (p *Provider) resolveExtendedKeyUsages(ctx context.Context, ids []string) ([]*extended_key_usagev1.CustomExtKeyUsage, error) {
	if p.ekus == nil {
		if len(ids) > 0 {
			return nil, x509Err.Errorf(ctx, "extended key usage store not available")
		}
		return nil, nil
	}
	uuids, err := parseUUIDs(ids)
	if err != nil {
		return nil, err
	}
	return p.ekus.GetCustomExtendedKeyUsages(ctx, uuids)
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(in))
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func parseUUIDs(ids []string) ([]uuid.UUID, error) {
	result := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		u, err := uuid.Parse(id)
		if err != nil {
			return nil, x509Err.Base().Wrapf(err, "invalid uuid %q", id)
		}
		result = append(result, u)
	}
	return result, nil
}
