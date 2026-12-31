package local

import (
	"context"
	"errors"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/otpki/otpki-pkg/oopsie"
	profilepb "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/pkg/pgx/utils"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store struct {
	db        database.Querier
	providers map[sdk.ID]sdk.Provider
}

func NewStore(db database.Querier, providers map[sdk.ID]sdk.Provider) *Store {
	return &Store{db: db, providers: providers}
}

func (s *Store) CreateCertificateProfile(ctx context.Context, prof *profilepb.CertificateProfile) (uuid.UUID, error) {
	if err := certificateprofile.ValidateProfile(ctx, prof, nil, nil, s.providers); err != nil {
		return uuid.Nil, err
	}
	model, err := certificateprofile.ProtoToModel(ctx, prof)
	if err != nil {
		return uuid.Nil, err
	}
	params := sqlDB.CertificateProfileToInsertParams(model)
	params.AllowedCertificateAuthorityIds = prof.GetAllowedCertificateAuthorityIdsUUID()
	params.PublisherIds = prof.GetPublisherIdsUUID()
	id, err := s.db.InsertCertificateProfile(ctx, params)
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.Nil, certificateprofile.ErrCertificateProfileAlreadyExists.Wrap(ctx, err)
		}
		return uuid.Nil, oopsie.In(certificateprofile.ServiceName).Wrap(ctx, err)
	}
	return id, nil
}

func (s *Store) GetCertificateProfile(ctx context.Context, id uuid.UUID) (*profilepb.CertificateProfile, error) {
	return getCertificateProfile(ctx, s.db, id)
}

func getCertificateProfile(ctx context.Context, q database.Querier, id uuid.UUID) (*profilepb.CertificateProfile, error) {
	prof, err := q.SelectCertificateProfile(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, certificateprofile.ErrCertificateProfileNotFound.Wrapf(ctx, err, "selecting certificate profile %s", id)
		}
		return nil, oopsie.In(certificateprofile.ServiceName).Wrapf(ctx, err, "selecting certificate profile %s", id)
	}
	protoProf, err := certificateprofile.ModelToProto(&prof.CertificateProfile, prof.AllowedCertificateAuthorityIds, prof.PublisherIds)
	if err != nil {
		return nil, oopsie.In(certificateprofile.ServiceName).Wrapf(ctx, err, "converting certificate profile %s to proto", id)
	}
	return protoProf, nil
}

func (s *Store) GetCertificateProfileByName(ctx context.Context, name string) (*profilepb.CertificateProfile, error) {
	prof, err := s.db.SelectCertificateProfileByName(ctx, name)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, certificateprofile.ErrCertificateProfileNotFound.Wrapf(ctx, err, "selecting certificate profile %q", name)
		}
		return nil, oopsie.In(certificateprofile.ServiceName).Wrapf(ctx, err, "selecting certificate profile %q", name)
	}
	protoProf, err := certificateprofile.ModelToProto(&prof.CertificateProfile, prof.AllowedCertificateAuthorityIds, prof.PublisherIds)
	if err != nil {
		return nil, oopsie.In(certificateprofile.ServiceName).Wrapf(ctx, err, "converting certificate profile %q to proto", name)
	}
	return protoProf, nil
}

func (s *Store) UpdateCertificateProfile(ctx context.Context, prof *profilepb.CertificateProfile, updateMask *fieldmaskpb.FieldMask) error {
	tx, hasTx := sqlDB.TxFromContext(ctx)
	if !hasTx {
		var err error
		tx, err = s.db.Conn().Begin(ctx)
		if err != nil {
			return oopsie.In(certificateprofile.ServiceName).Wrapf(ctx, err, "starting certificate profile update")
		}
		ctx = sqlDB.ContextWithTx(ctx, tx)
		defer func() {
			_ = tx.Rollback(ctx)
		}()
	}

	if err := certificateprofile.ValidateProfile(ctx, prof, updateMask, func(qtx context.Context) (*profilepb.CertificateProfile, error) {
		return s.GetCertificateProfile(qtx, prof.GetIdUUID())
	}, s.providers); err != nil {
		return err
	}
	model, err := certificateprofile.ProtoToModel(ctx, prof)
	if err != nil {
		return err
	}
	params := sqlDB.CertificateProfileToUpdateParams(model, updateMask)
	params.AllowedCertificateAuthorityIds = prof.GetAllowedCertificateAuthorityIdsUUID()
	params.PublisherIds = prof.GetPublisherIdsUUID()
	params.FieldMask, err = utils.BuildConditionalFieldMask(updateMask, params.FieldMask, []string{"allowed_certificate_authority_ids", "publisher_ids"})
	if err != nil {
		return certificateprofile.ErrCertificateProfileInvalidData.Wrap(ctx, err)
	}
	if _, err := s.db.UpdateCertificateProfile(ctx, params); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return certificateprofile.ErrCertificateProfileNotFound.Wrapf(ctx, err, "updating certificate profile %s", prof.GetIdUUID())
		}
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return certificateprofile.ErrCertificateProfileAlreadyExists.Wrap(ctx, err)
		}
		return oopsie.In(certificateprofile.ServiceName).Wrapf(ctx, err, "updating certificate profile %s", prof.GetIdUUID())
	}
	if !hasTx {
		if err := tx.Commit(ctx); err != nil {
			return oopsie.In(certificateprofile.ServiceName).Wrapf(ctx, err, "committing certificate profile update")
		}
	}
	return nil
}

func (s *Store) DeleteCertificateProfile(ctx context.Context, id uuid.UUID) error {
	if err := s.db.DeleteCertificateProfile(ctx, id); err != nil {
		return oopsie.In(certificateprofile.ServiceName).Wrapf(ctx, err, "deleting certificate profile %s", id)
	}
	return nil
}

func (s *Store) GetCertificateProfileList(ctx context.Context, query *queryPB.PaginationRequest) ([]*profilepb.CertificateProfile, *queryPB.PaginationResponse, error) {
	joinConfig := &paginate.ExtendedJoinConfig{
		AdditionalColumns: []string{
			"COALESCE((SELECT ARRAY_AGG(certificate_authority_id ORDER BY certificate_authority_id) FROM certificate_profile_certificate_authorities WHERE certificate_profile_id = certificate_profiles.id), '{}')::uuid[] AS allowed_certificate_authority_ids",
			"COALESCE((SELECT ARRAY_AGG(publisher_id ORDER BY publisher_id) FROM certificate_profile_publishers WHERE certificate_profile_id = certificate_profiles.id), '{}')::uuid[] AS publisher_ids",
		},
	}
	data, meta, err := paginate.ProtoPaginateExtended(
		ctx,
		s.db.Conn(),
		nil,
		"certificate_profiles",
		query,
		certificateprofile.ModelToProtoWithAdditionalData,
		joinConfig,
	)
	if err != nil {
		return nil, nil, oopsie.In(certificateprofile.ServiceName).Wrap(ctx, err)
	}
	return data, meta, nil
}
