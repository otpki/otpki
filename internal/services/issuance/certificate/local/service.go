package local

import (
	"context"

	"github.com/google/uuid"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	publisherPB "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
)

type Service struct {
	*Store
	certificateAuthorities certificateauthority.Store
	certificateProfiles    certificateprofile.Store
	publishers             publishers.Service
	workItems              workitem.Store
}

func NewService(store *Store, certificateAuthorities certificateauthority.Store, certificateProfiles certificateprofile.Store, publisherService publishers.Service, workItems workitem.Store) *Service {
	return &Service{
		Store:                  store,
		certificateAuthorities: certificateAuthorities,
		certificateProfiles:    certificateProfiles,
		publishers:             publisherService,
		workItems:              workItems,
	}
}

func (s *Service) publishRevokedCertificate(ctx context.Context, certificate *certificatePB.Certificate) error {
	publisherIDs, err := s.publisherIDs(ctx, certificate)
	if err != nil {
		return err
	}
	return s.publishers.PublishTo(
		ctx,
		publisherIDs,
		publisherPB.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_CERTIFICATE_REVOKED,
		&publisherPB.CertificateRevokedPayload{Certificate: certificate},
	)
}

func (s *Service) publisherIDs(ctx context.Context, certificate *certificatePB.Certificate) ([]uuid.UUID, error) {
	if certificate == nil || certificate.IssuanceMetadata == nil {
		return nil, nil
	}
	metadata := certificate.IssuanceMetadata
	if profileID := metadata.GetIssuedFromCertificateProfileIdUUID(); profileID != uuid.Nil {
		profile, err := s.certificateProfiles.GetCertificateProfile(ctx, profileID)
		if err != nil {
			return nil, err
		}
		if publisherIDs := profile.GetPublisherIdsUUID(); len(publisherIDs) > 0 {
			return publisherIDs, nil
		}
	}
	certificateAuthorityID := metadata.GetIssuedByCertificateAuthorityIdUUID()
	if certificateAuthorityID == uuid.Nil {
		return nil, nil
	}
	certificateAuthority, err := s.certificateAuthorities.GetCertificateAuthority(ctx, certificateAuthorityID)
	if err != nil {
		return nil, err
	}
	return certificateAuthority.GetPublisherIdsUUID(), nil
}
