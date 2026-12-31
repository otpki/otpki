package local

import (
	"context"

	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/pkg/pgx/utils"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
)

func (s *Service) checkKeyReuse(ctx context.Context, provider sdk.Provider, ca *caPB.CertificateAuthority, request *certificateauthority.IssueRequest) error {
	fingerprinter, ok := provider.(sdk.PublicKeyFingerprinter)
	if !ok {
		return certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "provider does not support public key policies")
	}
	fingerprint, err := fingerprinter.PublicKeyFingerprint(ctx, request.SigningRequest)
	if err != nil {
		return certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	if fingerprint == "" {
		return certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "invalid public key fingerprint")
	}
	// Certificates from before the index was introduced still count. Populate
	// their fingerprints once under the same CA lock used for the reuse check.
	previous, err := s.db.SelectIssuedCertificatesWithoutPublicKeyHash(ctx, sqlDB.SelectIssuedCertificatesWithoutPublicKeyHashParams{
		IssuedByCertificateAuthorityID: ca.GetIdUUID(),
		ProviderID:                     ca.GetProviderId(),
	})
	if err != nil {
		return err
	}
	for _, cert := range previous {
		hash, err := fingerprinter.PublicKeyFingerprint(ctx, &caPB.CertificateAuthorityArtifact{Format: cert.Format, Data: cert.Data})
		if err != nil {
			return err
		}
		if err := s.db.SetCertificatePublicKeyHash(ctx, sqlDB.SetCertificatePublicKeyHashParams{ID: cert.ID, PublicKeyHash: utils.PGXText(&hash)}); err != nil {
			return err
		}
	}
	used, err := s.db.CertificatePublicKeyExists(ctx, sqlDB.CertificatePublicKeyExistsParams{
		IssuedByCertificateAuthorityID: ca.GetIdUUID(),
		PublicKeyHash:                  utils.PGXText(&fingerprint),
		RejectKeyReuse:                 ca.GetRejectKeyReuse(),
		EndEntityID:                    utils.PGXUUID(request.EndEntity.GetIdUUID()),
		ProviderID:                     ca.GetProviderId(),
	})
	if err != nil {
		return err
	}
	if used && !ca.GetRejectKeyReuse() {
		return certificateauthority.ErrCertificateAuthorityPublicKeyNotUnique.New(ctx, "public key is already certified for another end entity or has no recorded owner")
	}
	if used {
		return certificateauthority.ErrCertificateAuthorityKeyReuse.New(ctx, "public key was already certified by this certificate authority")
	}
	return nil
}
