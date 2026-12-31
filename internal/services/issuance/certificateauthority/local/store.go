package local

import (
	"context"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"slices"
	"strings"
	"time"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/otpki/otpki-pkg/oopsie"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	revocationListPB "github.com/otpki/otpki/gen/otpki/common/core/revocation_list/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/pkg/pgx/utils"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"github.com/otpki/pgprotopaginate/paginate"
	"github.com/samber/lo"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type Store struct {
	db        database.Querier
	providers map[sdk.ID]sdk.Provider
}

func NewStore(db database.Querier, providers map[sdk.ID]sdk.Provider) *Store {
	return &Store{db: db, providers: providers}
}

func (s *Store) validateProviderConfig(ctx context.Context, ca *caPB.CertificateAuthority) error {
	id, err := sdk.ParseID(ca.GetProviderId())
	if err != nil {
		return certificateauthority.AuthorityValidationError(ctx, err)
	}
	provider := s.providers[id]
	if provider == nil {
		return certificateauthority.ErrCertificateAuthorityInvalidData.Errorf(ctx, "certificate authority provider %q is not registered", id)
	}
	if err := provider.ValidateCertificateAuthority(ctx, ca); err != nil {
		return certificateauthority.AuthorityValidationError(ctx, err)
	}
	return nil
}

func (s *Store) CreateCertificateAuthority(ctx context.Context, ca *caPB.CertificateAuthority) (uuid.UUID, error) {
	model, err := certificateauthority.ProtoToModel(ca)
	if err != nil {
		return uuid.Nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return uuid.Nil, oopsie.In(certificateauthority.ServiceName).Wrap(ctx, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.db.WithTx(tx)
	id, err := q.InsertCertificateAuthority(ctx, sqlDB.CertificateAuthorityToInsertParams(model))
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.Nil, certificateauthority.ErrCertificateAuthorityAlreadyExists.Wrap(ctx, err)
		}
		return uuid.Nil, oopsie.In(certificateauthority.ServiceName).Wrap(ctx, err)
	}
	if err := q.ReplaceCertificateAuthorityPublishers(ctx, sqlDB.ReplaceCertificateAuthorityPublishersParams{
		CertificateAuthorityID: id,
		PublisherIds:           ca.GetPublisherIdsUUID(),
	}); err != nil {
		return uuid.Nil, oopsie.In(certificateauthority.ServiceName).Wrap(ctx, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, oopsie.In(certificateauthority.ServiceName).Wrap(ctx, err)
	}
	return id, nil
}

func (s *Store) GetCertificateAuthority(ctx context.Context, id uuid.UUID) (*caPB.CertificateAuthority, error) {
	row, err := s.db.SelectCertificateAuthority(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, certificateauthority.ErrCertificateAuthorityNotFound.Wrapf(ctx, err, "selecting certificate authority %s", id)
		}
		return nil, oopsie.In(certificateauthority.ServiceName).Wrapf(ctx, err, "selecting certificate authority %s", id)
	}
	ca, err := certificateauthority.ModelToProto(&row.CertificateAuthority, row.PublisherIds)
	if err != nil {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	if err := s.hydrateChains(ctx, ca); err != nil {
		return nil, err
	}
	if err := s.hydrateLinkCertificates(ctx, ca); err != nil {
		return nil, err
	}
	if err := s.applyEffectiveStatus(ctx, ca); err != nil {
		return nil, err
	}
	return ca, nil
}

func (s *Store) GetCertificateAuthorityList(ctx context.Context, request *queryPB.PaginationRequest) ([]*caPB.CertificateAuthority, *queryPB.PaginationResponse, error) {
	join := &paginate.ExtendedJoinConfig{AdditionalColumns: []string{
		"COALESCE((SELECT ARRAY_AGG(publisher_id ORDER BY publisher_id) FROM certificate_authority_publishers WHERE certificate_authority_id = certificate_authorities.id), '{}')::uuid[] AS publisher_ids",
	}}
	data, pagination, err := paginate.ProtoPaginateExtended(ctx, s.db.Conn(), nil, "certificate_authorities", request, func(model *sqlDB.CertificateAuthority, additional map[string]any) (*caPB.CertificateAuthority, error) {
		return certificateauthority.ModelToProto(model, utils.AnySliceToSlice[uuid.UUID](additional["publisher_ids"]))
	}, join)
	if err != nil {
		return nil, nil, oopsie.In(certificateauthority.ServiceName).Wrap(ctx, err)
	}
	for _, ca := range data {
		if err := s.hydrateChains(ctx, ca); err != nil {
			return nil, nil, err
		}
		if err := s.applyEffectiveStatus(ctx, ca); err != nil {
			return nil, nil, err
		}
	}
	return data, pagination, nil
}

func (s *Store) applyEffectiveStatus(ctx context.Context, ca *caPB.CertificateAuthority) error {
	if ca == nil || ca.Status == caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_REVOKED {
		return nil
	}
	activeCert, err := s.db.SelectActiveCertificateAuthorityCertificate(ctx, ca.GetIdUUID())
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return oopsie.In(certificateauthority.ServiceName).Wrapf(ctx, err, "selecting active certificate for certificate authority %s", ca.GetIdUUID())
	}
	if activeCert.Certificate.NotAfter.Valid && activeCert.Certificate.NotAfter.Time.Before(time.Now().UTC()) {
		ca.Status = caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_EXPIRED
	}
	return nil
}

func (s *Store) UpdateCertificateAuthority(ctx context.Context, ca *caPB.CertificateAuthority, mask *fieldmaskpb.FieldMask) error {
	model, err := certificateauthority.ProtoToModel(ca)
	if err != nil {
		return certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	mask = certificateAuthorityUpdateMask(mask)
	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return oopsie.In(certificateauthority.ServiceName).Wrap(ctx, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.db.WithTx(tx)
	if slices.Contains(mask.Paths, "provider_config") {
		current, err := q.SelectCertificateAuthority(ctx, ca.GetIdUUID())
		if errors.Is(err, pgx.ErrNoRows) {
			return certificateauthority.ErrCertificateAuthorityNotFound.Wrapf(ctx, err, "updating certificate authority %s", ca.GetIdUUID())
		}
		if err != nil {
			return oopsie.In(certificateauthority.ServiceName).Wrap(ctx, err)
		}
		updated := proto.CloneOf(ca)
		updated.ProviderId = current.CertificateAuthority.ProviderID
		if err := s.validateProviderConfig(ctx, updated); err != nil {
			return err
		}
	}

	if _, err := q.UpdateCertificateAuthority(ctx, sqlDB.CertificateAuthorityToUpdateParams(model, mask)); err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.ConstraintName == "certificate_authorities_key_reuse_persistence_check" {
			return certificateauthority.ErrCertificateAuthorityInvalidData.Wrapf(ctx, err, "ephemeral certificates and public key policies cannot both be enabled")
		}
		if errors.Is(err, pgx.ErrNoRows) {
			// The update could have been skipped either because the CA does not
			// exist or because the expected updated_at no longer matches.
			if _, selectErr := q.SelectCertificateAuthority(ctx, ca.GetIdUUID()); selectErr == nil {
				return certificateauthority.ErrCertificateAuthorityConcurrentUpdate.Wrapf(ctx, err, "certificate authority %s was modified since it was read", ca.GetIdUUID())
			}
			return certificateauthority.ErrCertificateAuthorityNotFound.Wrapf(ctx, err, "updating certificate authority %s", ca.GetIdUUID())
		}
		return oopsie.In(certificateauthority.ServiceName).Wrap(ctx, err)
	}
	if slices.Contains(mask.Paths, "publisher_ids") {
		if err := q.ReplaceCertificateAuthorityPublishers(ctx, sqlDB.ReplaceCertificateAuthorityPublishersParams{
			CertificateAuthorityID: ca.GetIdUUID(),
			PublisherIds:           ca.GetPublisherIdsUUID(),
		}); err != nil {
			return oopsie.In(certificateauthority.ServiceName).Wrap(ctx, err)
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) DeleteCertificateAuthority(ctx context.Context, id uuid.UUID) error {
	if err := s.db.DeleteCertificateAuthority(ctx, id); err != nil {
		return oopsie.In(certificateauthority.ServiceName).Wrapf(ctx, err, "deleting certificate authority %s", id)
	}
	return nil
}

func (s *Store) SetCertificateAuthorityRolloverKeys(ctx context.Context, id, keyID uuid.UUID, alternativeKeyID uuid.NullUUID) error {
	_, err := s.db.SetCertificateAuthorityRolloverKeys(ctx, sqlDB.SetCertificateAuthorityRolloverKeysParams{ID: id, RolloverKey: utils.PGXUUID(keyID), RolloverAlternativeKey: alternativeKeyID})
	return err
}

func (s *Store) ClearCertificateAuthorityRollover(ctx context.Context, id uuid.UUID) error {
	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.db.WithTx(tx)
	if err := q.DeleteStagedCertificateAuthorityCertificate(ctx, id); err != nil {
		return err
	}
	if _, err := q.ClearCertificateAuthorityRolloverKeys(ctx, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) PromoteCertificateAuthorityRollover(ctx context.Context, id uuid.UUID, activatedAt time.Time) error {
	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.db.WithTx(tx)
	if _, err := q.ActivateCertificateAuthorityRollover(ctx, sqlDB.ActivateCertificateAuthorityRolloverParams{ActivatedAt: utils.PGXTimestamptz(&activatedAt), CertificateAuthorityID: id}); err != nil {
		return err
	}
	if _, err := q.PromoteCertificateAuthorityRolloverKeys(ctx, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) ActivateRenewedCertificateAuthorityChain(ctx context.Context, id uuid.UUID, activatedAt time.Time) error {
	_, err := s.db.ActivateCertificateAuthorityRollover(ctx, sqlDB.ActivateCertificateAuthorityRolloverParams{ActivatedAt: utils.PGXTimestamptz(&activatedAt), CertificateAuthorityID: id})
	return err
}

func (s *Store) ActivateInitialCertificateAuthorityChain(ctx context.Context, id uuid.UUID, activatedAt time.Time) error {
	_, err := s.db.ActivateInitialCertificateAuthorityCertificate(ctx, sqlDB.ActivateInitialCertificateAuthorityCertificateParams{ActivatedAt: utils.PGXTimestamptz(&activatedAt), CertificateAuthorityID: id})
	return err
}

func (s *Store) GetCertificateAuthorityCertificate(ctx context.Context, id uuid.UUID) (*certificatePB.Certificate, error) {
	row, err := s.db.SelectActiveCertificateAuthorityCertificate(ctx, id)
	if err != nil {
		return nil, err
	}
	chainRows, err := s.db.SelectActiveCertificateAuthorityChain(ctx, id)
	if err != nil {
		return nil, err
	}
	chain := make([]*caPB.CertificateAuthorityArtifact, len(chainRows))
	for i, artifact := range chainRows {
		chain[i] = &caPB.CertificateAuthorityArtifact{Format: artifact.Format, Data: artifact.Data}
	}
	metadata := certificate.ModelMetadata{
		CertificateAuthorityID:    utils.PGXUUID(row.CertificateAuthorityCertificate.CertificateAuthorityID),
		Generation:                row.CertificateAuthorityCertificate.Generation,
		AuthorityKeyID:            row.CertificateAuthorityCertificate.KeyID,
		AuthorityAlternativeKeyID: row.CertificateAuthorityCertificate.AlternativeKeyID,
		ActivatedAt:               row.CertificateAuthorityCertificate.ActivatedAt,
		RetiredAt:                 row.CertificateAuthorityCertificate.RetiredAt,
	}
	return certificate.ModelToProto(&row.Certificate, nil, metadata, chain)
}

func (s *Store) GetCertificateIssuer(ctx context.Context, certificateID uuid.UUID) (*caPB.CertificateAuthorityArtifact, error) {
	row, err := s.db.SelectCertificateAuthorityCertificate(ctx, certificateID)
	if err != nil {
		return nil, err
	}
	return &caPB.CertificateAuthorityArtifact{Format: row.Certificate.Format, Data: row.Certificate.Data}, nil
}

func (s *Store) PersistRevocationLists(ctx context.Context, lists []*revocationListPB.RevocationList) error {
	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.db.WithTx(tx)
	for _, list := range lists {
		model, err := certificateauthority.RecordToModel(list)
		if err != nil {
			return err
		}
		id, err := q.InsertRevocationList(ctx, sqlDB.RevocationListToInsertParams(model))
		if err != nil {
			return err
		}
		list.Id = id.String()
	}
	return tx.Commit(ctx)
}

func (s *Store) GetRevocationList(ctx context.Context, id uuid.UUID) (*revocationListPB.RevocationList, error) {
	row, err := s.db.SelectRevocationList(ctx, id)
	if err != nil {
		return nil, err
	}
	return revocationListModelToProto(&row)
}

func (s *Store) GetCurrentRevocationLists(ctx context.Context, id uuid.UUID) ([]*revocationListPB.RevocationList, error) {
	rows, err := s.db.SelectCurrentRevocationListsByCertificateAuthorityID(ctx, id)
	if err != nil {
		return nil, err
	}
	result := make([]*revocationListPB.RevocationList, len(rows))
	for i := range rows {
		result[i], err = revocationListModelToProto(&rows[i])
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

func (s *Store) ImportCertificateAuthorities(ctx context.Context, page []*caPB.CertificateAuthority, _ bool) (int64, error) {
	params := make([]sqlDB.MassInsertCertificateAuthorityBatchParams, 0, len(page))
	now := time.Now()
	for _, ca := range page {
		if err := s.validateProviderConfig(ctx, ca); err != nil {
			return 0, err
		}
		model, err := certificateauthority.ProtoToModel(ca)
		if err != nil {
			return 0, err
		}
		createdAt := lo.FromPtrOr(timestampPointer(ca.GetCreatedAt()), now)
		updatedAt := lo.FromPtrOr(timestampPointer(ca.GetUpdatedAt()), createdAt)
		model.CreatedAt = utils.PGXTimestamptz(&createdAt)
		model.UpdatedAt = utils.PGXTimestamptz(&updatedAt)
		params = append(params, massInsertCertificateAuthorityParams(model))
	}
	count, err := s.db.MassInsertCertificateAuthorityBatch(ctx, params)
	if err != nil {
		return 0, err
	}
	for _, ca := range page {
		if err := s.db.ReplaceCertificateAuthorityPublishers(ctx, sqlDB.ReplaceCertificateAuthorityPublishersParams{CertificateAuthorityID: ca.GetIdUUID(), PublisherIds: ca.GetPublisherIdsUUID()}); err != nil {
			return 0, err
		}
	}
	return count, nil
}

func (s *Store) ExportCertificateAuthorities(ctx context.Context, request *queryPB.PaginationRequest) ([]*caPB.CertificateAuthority, *queryPB.PaginationResponse, error) {
	return s.GetCertificateAuthorityList(ctx, request)
}

func (s *Store) hydrateChains(ctx context.Context, ca *caPB.CertificateAuthority) error {
	active, err := s.db.SelectActiveCertificateAuthorityChain(ctx, ca.GetIdUUID())
	if err != nil {
		return err
	}
	ca.CertificateChain = make([]*caPB.CertificateAuthorityArtifact, len(active))
	for i, artifact := range active {
		ca.CertificateChain[i] = &caPB.CertificateAuthorityArtifact{Format: artifact.Format, Data: artifact.Data}
	}
	rollover, err := s.db.SelectRolloverCertificateAuthorityChain(ctx, ca.GetIdUUID())
	if err != nil {
		return err
	}
	ca.RolloverCertificateChain = make([]*caPB.CertificateAuthorityArtifact, len(rollover))
	for i, artifact := range rollover {
		ca.RolloverCertificateChain[i] = &caPB.CertificateAuthorityArtifact{Format: artifact.Format, Data: artifact.Data}
	}
	renewed, err := s.db.SelectRenewedCertificateAuthorityArtifacts(ctx, ca.GetIdUUID())
	if err != nil {
		return err
	}
	ca.RenewedCertificates = make([]*caPB.CertificateAuthorityArtifact, len(renewed))
	for i, artifact := range renewed {
		ca.RenewedCertificates[i] = &caPB.CertificateAuthorityArtifact{Format: artifact.Format, Data: artifact.Data}
	}
	return nil
}

func (s *Store) hydrateLinkCertificates(ctx context.Context, ca *caPB.CertificateAuthority) error {
	rows, err := s.db.SelectCertificateAuthorityLinkCertificates(ctx, ca.GetIdUUID())
	if err != nil {
		return err
	}
	ca.LinkCertificates = make([]*caPB.LinkCertificate, 0, len(rows))
	for _, row := range rows {
		link, err := s.linkCertificateModelToProto(ctx, row)
		if err != nil {
			return err
		}
		ca.LinkCertificates = append(ca.LinkCertificates, link)
	}
	return nil
}

func (s *Store) linkCertificateModelToProto(ctx context.Context, row sqlDB.CertificateAuthorityLinkCertificate) (*caPB.LinkCertificate, error) {
	certRow, err := s.db.SelectCertificate(ctx, row.CertificateID)
	if err != nil {
		return nil, oopsie.In(certificateauthority.ServiceName).Wrapf(ctx, err, "selecting link certificate %s", row.CertificateID)
	}
	chainRows, err := s.db.SelectCertificateChain(ctx, row.CertificateID)
	if err != nil {
		return nil, oopsie.In(certificateauthority.ServiceName).Wrapf(ctx, err, "selecting link certificate chain %s", row.CertificateID)
	}
	metadata := certificate.ModelMetadata{
		CertificateAuthorityID:    utils.PGXUUID(row.CertificateAuthorityID),
		Generation:                pgtype.Int8{Int64: row.Generation, Valid: true},
		AuthorityKeyID:            utils.PGXUUID(row.KeyID),
		AuthorityAlternativeKeyID: row.AlternativeKeyID,
	}
	if len(chainRows) > 1 {
		metadata.IssuerCertificateID = utils.PGXUUID(chainRows[1].ID)
	}
	issued := certificate.BuildIssuedCertificateFromNullableFields(
		certRow.CertificateID,
		certRow.IssuedFromCertificateProfileID,
		certRow.EndEntityID,
		certRow.IssuedByCertificateAuthorityID,
		certRow.IssuedByKeyID,
		certRow.IssuedByAlternativeKeyID,
		certRow.ProtocolUsed,
		certRow.PartitionIdentifier,
		certRow.StatusUpdatedAt,
	)
	cert, err := certificate.ModelToProto(&certRow.Certificate, issued, metadata, certificate.ChainArtifacts(chainRows))
	if err != nil {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrapf(ctx, err, "converting link certificate %s", row.CertificateID)
	}
	link := &caPB.LinkCertificate{
		Id:               cert.GetId(),
		CertificateChain: cert.GetCertificateChain(),
		ProviderMetadata: cert.GetProviderMetadata(),
		NotBefore:        cert.GetNotBefore(),
		NotAfter:         cert.GetNotAfter(),
		Generation:       cert.GetAuthorityMetadata().GetGeneration(),
		KeyId:            cert.GetAuthorityMetadata().GetKeyId(),
		AlternativeKeyId: cert.GetAuthorityMetadata().AlternativeKeyId,
	}
	return link, nil
}

func (s *Store) NextCertificateAuthorityLinkGeneration(ctx context.Context, id uuid.UUID) (uint64, error) {
	next, err := s.db.SelectNextCertificateAuthorityLinkGeneration(ctx, id)
	if err != nil {
		return 0, oopsie.In(certificateauthority.ServiceName).Wrapf(ctx, err, "selecting next link generation for certificate authority %s", id)
	}
	if next < 0 {
		return 0, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "next link generation must not be negative")
	}
	return uint64(next), nil
}

func (s *Store) PersistCertificateAuthorityLinkCertificate(ctx context.Context, id uuid.UUID, cert *certificatePB.Certificate, generation uint64, keyID uuid.UUID, alternativeKeyID uuid.NullUUID, issuerCertificateID uuid.UUID) (*certificatePB.Certificate, error) {
	if cert == nil || len(cert.CertificateChain) == 0 {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "link certificate is required")
	}
	if generation > math.MaxInt64 {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "link generation exceeds bigint range")
	}
	storedGeneration := int64(generation)
	model, err := certificate.RecordToModel(cert, cert.CertificateChain[0])
	if err != nil {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}

	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return nil, oopsie.In(certificateauthority.ServiceName).Wrap(ctx, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.db.WithTx(tx)

	certificateID, err := q.InsertCertificate(ctx, sqlDB.CertificateToInsertParams(model))
	if err != nil {
		return nil, oopsie.In(certificateauthority.ServiceName).Wrapf(ctx, err, "inserting link certificate for certificate authority %s", id)
	}
	if err := q.InsertCertificateIssuer(ctx, sqlDB.InsertCertificateIssuerParams{
		CertificateID:       certificateID,
		IssuerCertificateID: issuerCertificateID,
	}); err != nil {
		return nil, oopsie.In(certificateauthority.ServiceName).Wrapf(ctx, err, "linking link certificate %s to issuer %s", certificateID, issuerCertificateID)
	}
	now := time.Now()
	if err := q.InsertCertificateAuthorityLinkCertificate(ctx, sqlDB.InsertCertificateAuthorityLinkCertificateParams{
		CertificateID:          certificateID,
		CertificateAuthorityID: id,
		Generation:             storedGeneration,
		KeyID:                  keyID,
		AlternativeKeyID:       alternativeKeyID,
		CreatedAt:              utils.PGXTimestamptz(&now),
	}); err != nil {
		return nil, oopsie.In(certificateauthority.ServiceName).Wrapf(ctx, err, "inserting link certificate metadata for certificate authority %s", id)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, oopsie.In(certificateauthority.ServiceName).Wrap(ctx, err)
	}

	row, err := s.db.SelectCertificate(ctx, certificateID)
	if err != nil {
		return nil, oopsie.In(certificateauthority.ServiceName).Wrapf(ctx, err, "selecting persisted link certificate %s", certificateID)
	}
	chainRows, err := s.db.SelectCertificateChain(ctx, certificateID)
	if err != nil {
		return nil, oopsie.In(certificateauthority.ServiceName).Wrapf(ctx, err, "selecting persisted link certificate chain %s", certificateID)
	}
	metadata := certificate.ModelMetadata{
		CertificateAuthorityID:    utils.PGXUUID(id),
		Generation:                pgtype.Int8{Int64: storedGeneration, Valid: true},
		AuthorityKeyID:            utils.PGXUUID(keyID),
		AuthorityAlternativeKeyID: alternativeKeyID,
	}
	if len(chainRows) > 1 {
		metadata.IssuerCertificateID = utils.PGXUUID(chainRows[1].ID)
	}
	issued := certificate.BuildIssuedCertificateFromNullableFields(
		row.CertificateID,
		row.IssuedFromCertificateProfileID,
		row.EndEntityID,
		row.IssuedByCertificateAuthorityID,
		row.IssuedByKeyID,
		row.IssuedByAlternativeKeyID,
		row.ProtocolUsed,
		row.PartitionIdentifier,
		row.StatusUpdatedAt,
	)
	return certificate.ModelToProto(&row.Certificate, issued, metadata, certificate.ChainArtifacts(chainRows))
}

func revocationListModelToProto(model *sqlDB.RevocationList) (*revocationListPB.RevocationList, error) {
	artifact := new(caPB.CertificateAuthorityArtifact)
	if err := proto.Unmarshal(model.Artifact, artifact); err != nil {
		return nil, err
	}
	number, err := utils.PGXNumericToBigInt(model.Number)
	if err != nil {
		return nil, err
	}
	result := &revocationListPB.RevocationList{
		Id: model.ID.String(), Artifact: artifact, CertificateAuthorityId: model.CertificateAuthorityID.String(), Number: number.String(), IsDelta: model.IsDelta,
		SigningKeyId: model.SigningKeyID.String(), PartitionIdentifier: model.PartitionIdentifier,
		ThisUpdate: timestamppb.New(model.ThisUpdate.Time), NextUpdate: timestamppb.New(model.NextUpdate.Time),
	}
	if model.BaseCrlNumber.Valid {
		base, err := utils.PGXNumericToBigInt(model.BaseCrlNumber)
		if err != nil {
			return nil, err
		}
		result.BaseNumber = base.String()
	}
	return result, nil
}

func certificateAuthorityUpdateMask(mask *fieldmaskpb.FieldMask) *fieldmaskpb.FieldMask {
	if mask != nil {
		result := proto.CloneOf(mask)
		result.Normalize()
		return result
	}
	return &fieldmaskpb.FieldMask{Paths: []string{
		"name", "description", "issuer", "issuer_certificate_authority_id", "certificate_profile_id", "ephemeral_end_entity", "ephemeral_certificate",
		"reject_key_reuse", "enforce_unique_public_keys", "leave_end_entity_unfinished", "add_edit_end_entity_approval_profile_id", "revocation_approval_profile_id", "ca_activation_approval_profile_id", "publisher_ids", "provider_config",
	}}
}

func massInsertCertificateAuthorityParams(model *sqlDB.CertificateAuthority) sqlDB.MassInsertCertificateAuthorityBatchParams {
	return sqlDB.MassInsertCertificateAuthorityBatchParams{
		ID: model.ID, CreatedAt: model.CreatedAt, UpdatedAt: model.UpdatedAt, Name: model.Name, Description: model.Description, Status: model.Status,
		Key: model.Key, AlternativeKey: model.AlternativeKey, RolloverKey: model.RolloverKey, RolloverAlternativeKey: model.RolloverAlternativeKey,
		Issuer: model.Issuer, IssuerCertificateAuthorityID: model.IssuerCertificateAuthorityID, CertificateProfileID: model.CertificateProfileID,
		EphemeralEndEntity: model.EphemeralEndEntity, EphemeralCertificate: model.EphemeralCertificate, LeaveEndEntityUnfinished: model.LeaveEndEntityUnfinished,
		RejectKeyReuse:                    model.RejectKeyReuse,
		EnforceUniquePublicKeys:           model.EnforceUniquePublicKeys,
		AddEditEndEntityApprovalProfileID: model.AddEditEndEntityApprovalProfileID, RevocationApprovalProfileID: model.RevocationApprovalProfileID,
		CaActivationApprovalProfileID: model.CaActivationApprovalProfileID, RevocationReason: model.RevocationReason, RevokedAt: model.RevokedAt,
		ProviderID: model.ProviderID, ProviderConfig: model.ProviderConfig,
		KeyRecoveryApprovalProfileID: model.KeyRecoveryApprovalProfileID,
	}
}

func timestampPointer(value *timestamppb.Timestamp) *time.Time {
	if value == nil {
		return nil
	}
	result := value.AsTime()
	return &result
}

func (s *Store) GetLatestRevocationListNumber(ctx context.Context, caID uuid.UUID, partID string) (*big.Int, error) {
	rows, err := s.db.SelectLatestRevocationListNumber(ctx, sqlDB.SelectLatestRevocationListNumberParams{
		CertificateAuthorityID: caID,
		PartitionIdentifier:    partID,
	})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return big.NewInt(0), nil
	}
	return utils.PGXNumericToBigInt(rows[0])
}

func (s *Store) GetLatestRevocationListByCAFingerprint(ctx context.Context, fingerprint, partID string) (*revocationListPB.RevocationList, error) {
	// Accept both SHA-1 and SHA-256 hex-encoded certificate fingerprints.
	clean := strings.ToLower(strings.ReplaceAll(fingerprint, ":", ""))
	if len(clean) != 40 && len(clean) != 64 {
		return nil, certificateauthority.ErrCertificateAuthorityNotFound.Errorf(ctx, "unsupported certificate fingerprint %q", fingerprint)
	}
	fpBytes, err := hex.DecodeString(clean)
	if err != nil {
		return nil, oopsie.In(certificateauthority.ServiceName).Wrapf(ctx, err, "decoding certificate fingerprint %q", fingerprint)
	}

	var caID uuid.UUID
	switch len(fpBytes) {
	case 32:
		caID, err = s.db.SelectCertificateAuthorityByFingerprintSHA256(ctx, fpBytes)
	case 20:
		caID, err = s.db.SelectCertificateAuthorityByFingerprintSHA1(ctx, fpBytes)
	default:
		return nil, certificateauthority.ErrCertificateAuthorityNotFound.Errorf(ctx, "unsupported certificate fingerprint %q", fingerprint)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, certificateauthority.ErrCertificateAuthorityNotFound.Wrapf(ctx, err, "no certificate authority with fingerprint %q", fingerprint)
		}
		return nil, oopsie.In(certificateauthority.ServiceName).Wrapf(ctx, err, "looking up certificate authority by fingerprint %q", fingerprint)
	}

	lists, err := s.GetCurrentRevocationLists(ctx, caID)
	if err != nil {
		return nil, oopsie.In(certificateauthority.ServiceName).Wrapf(ctx, err, "getting current revocation lists for CA %s", caID)
	}
	if len(lists) == 0 {
		return nil, certificateauthority.ErrRevocationListNotFound.Errorf(ctx, "no current revocation list for certificate authority %s", caID)
	}

	var filtered []*revocationListPB.RevocationList
	for _, l := range lists {
		if l.GetPartitionIdentifier() == partID {
			filtered = append(filtered, l)
		}
	}
	if len(filtered) == 0 {
		return nil, certificateauthority.ErrRevocationListNotFound.Errorf(ctx, "no current revocation list for CA %s and partition %q", caID, partID)
	}

	latest := filtered[0]
	for _, l := range filtered[1:] {
		if l.GetThisUpdate().AsTime().After(latest.GetThisUpdate().AsTime()) {
			latest = l
		}
	}
	return latest, nil
}
