package local

import (
	"context"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	profilepb "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/pkg/pgx/utils"
	"github.com/otpki/pgprotopaginate/paginate"
)

func (s *Store) ImportCertificateProfiles(ctx context.Context, page []*profilepb.CertificateProfile, _ bool) (int64, error) {
	profiles := make([]sqlDB.MassInsertCertificateProfileBatchParams, 0, len(page))
	certificateAuthorities := make([]sqlDB.MassInsertCertificateProfileCertificateAuthoritiesParams, 0)
	publishers := make([]sqlDB.MassInsertCertificateProfilePublishersParams, 0)
	for _, prof := range page {
		if err := certificateprofile.ValidateProfile(ctx, prof, nil, nil, s.providers); err != nil {
			return 0, err
		}
		params, err := convertForImport(ctx, prof)
		if err != nil {
			return 0, err
		}
		profiles = append(profiles, *params)
		for _, certificateAuthorityID := range prof.GetAllowedCertificateAuthorityIdsUUID() {
			certificateAuthorities = append(certificateAuthorities, sqlDB.MassInsertCertificateProfileCertificateAuthoritiesParams{
				CertificateProfileID:   prof.GetIdUUID(),
				CertificateAuthorityID: certificateAuthorityID,
			})
		}
		for _, publisherID := range prof.GetPublisherIdsUUID() {
			publishers = append(publishers, sqlDB.MassInsertCertificateProfilePublishersParams{
				CertificateProfileID: prof.GetIdUUID(),
				PublisherID:          publisherID,
			})
		}
	}

	n, err := s.db.MassInsertCertificateProfileBatch(ctx, profiles)
	if err != nil {
		return 0, err
	}
	if _, err := s.db.MassInsertCertificateProfileCertificateAuthorities(ctx, certificateAuthorities); err != nil {
		return 0, err
	}
	if _, err := s.db.MassInsertCertificateProfilePublishers(ctx, publishers); err != nil {
		return 0, err
	}
	return n, nil
}

func (s *Store) ExportCertificateProfiles(ctx context.Context, query *queryv1.PaginationRequest) ([]*profilepb.CertificateProfile, *queryv1.PaginationResponse, error) {
	joinConfig := &paginate.ExtendedJoinConfig{
		AdditionalColumns: []string{
			"COALESCE((SELECT ARRAY_AGG(certificate_authority_id ORDER BY certificate_authority_id) FROM certificate_profile_certificate_authorities WHERE certificate_profile_id = certificate_profiles.id), '{}')::uuid[] AS allowed_certificate_authority_ids",
			"COALESCE((SELECT ARRAY_AGG(publisher_id ORDER BY publisher_id) FROM certificate_profile_publishers WHERE certificate_profile_id = certificate_profiles.id), '{}')::uuid[] AS publisher_ids",
		},
	}
	return paginate.ProtoPaginateExtended(ctx, s.db.Conn(), nil, "certificate_profiles", query, certificateprofile.ModelToProtoWithAdditionalData, joinConfig)
}

func convertForImport(ctx context.Context, prof *profilepb.CertificateProfile) (*sqlDB.MassInsertCertificateProfileBatchParams, error) {
	model, err := certificateprofile.ProtoToModel(ctx, prof)
	if err != nil {
		return nil, err
	}
	model.CreatedAt = utils.PGXTimestamptz(new(prof.GetCreatedAt().AsTime()))
	model.UpdatedAt = utils.PGXTimestamptz(new(prof.GetUpdatedAt().AsTime()))
	return &sqlDB.MassInsertCertificateProfileBatchParams{
		ID:                                model.ID,
		CreatedAt:                         model.CreatedAt,
		UpdatedAt:                         model.UpdatedAt,
		Name:                              model.Name,
		Description:                       model.Description,
		Purpose:                           model.Purpose,
		ValidityDuration:                  model.ValidityDuration,
		ValidityEndDate:                   model.ValidityEndDate,
		ValidityOffset:                    model.ValidityOffset,
		AllowValidityOverride:             model.AllowValidityOverride,
		AllowExpiredValidityEndDate:       model.AllowExpiredValidityEndDate,
		ForbiddenExpirationDays:           model.ForbiddenExpirationDays,
		ExpirationAdjustmentDirection:     model.ExpirationAdjustmentDirection,
		EphemeralCertificate:              model.EphemeralCertificate,
		AddEditEndEntityApprovalProfileID: model.AddEditEndEntityApprovalProfileID,
		RevocationApprovalProfileID:       model.RevocationApprovalProfileID,
		ProviderID:                        model.ProviderID,
		ProviderConfig:                    model.ProviderConfig,
		KeyRecoveryApprovalProfileID:      model.KeyRecoveryApprovalProfileID,
	}, nil
}
