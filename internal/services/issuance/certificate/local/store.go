package local

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/pkg/pgx/utils"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type Store struct {
	db        database.Querier
	providers map[sdk.ID]sdk.Provider
}

func NewStore(db database.Querier, providers map[sdk.ID]sdk.Provider) *Store {
	return &Store{db: db, providers: providers}
}

func (s *Store) PersistCertificate(ctx context.Context, cert *certificatePB.Certificate, ephemeral bool) (*certificatePB.Certificate, error) {
	if cert == nil || len(cert.CertificateChain) == 0 {
		return nil, certificate.ErrCertificateInvalidData.New(ctx, "certificate chain is required")
	}
	if ephemeral {
		return cert, nil
	}

	var authorityParams *sqlDB.MassInsertCertificateAuthorityCertificateBatchParams
	if authority := cert.AuthorityMetadata; authority != nil {
		var err error
		authorityParams, err = authorityCertificateParams(uuid.Nil, authority)
		if err != nil {
			return nil, certificate.ErrCertificateInvalidData.Wrap(ctx, err)
		}
	}

	models, err := s.certificateModels(ctx, cert)
	if err != nil {
		return nil, certificate.ErrCertificateInvalidData.Wrap(ctx, err)
	}
	var ownsTx bool
	dbCtx := ctx
	var tx pgx.Tx

	if existingTx, ok := sqlDB.TxFromContext(ctx); ok {
		tx = existingTx
	} else {
		var err error
		tx, err = s.db.Conn().Begin(ctx)
		if err != nil {
			return nil, oopsie.In(certificate.ServiceName).Wrap(ctx, err)
		}
		dbCtx = sqlDB.ContextWithTx(ctx, tx)
		ownsTx = true
	}
	rollback := func(err error) (*certificatePB.Certificate, error) {
		if ownsTx {
			_ = tx.Rollback(ctx)
		}
		return nil, err
	}

	ids := make([]uuid.UUID, len(cert.CertificateChain))
	for i := range cert.CertificateChain {
		ids[i], err = s.db.InsertCertificate(dbCtx, sqlDB.CertificateToInsertParams(models[i]))
		if err != nil {
			return rollback(oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "inserting certificate artifact %d", i))
		}
		if i > 0 {
			if err := s.db.InsertCertificateIssuer(dbCtx, sqlDB.CertificateIssuerToInsertParams(certificate.IssuerRecordToModel(ids[i-1], ids[i]))); err != nil {
				return rollback(oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "linking certificate artifact %d to its issuer", i-1))
			}
		}
	}

	if issuance := cert.IssuanceMetadata; issuance != nil {
		model, err := certificate.IssuedCertificateRecordToModel(ids[0], issuance)
		if err != nil {
			return rollback(certificate.ErrCertificateInvalidData.Wrap(ctx, err))
		}
		if err := s.db.InsertIssuedCertificate(dbCtx, sqlDB.IssuedCertificateToInsertParams(model)); err != nil {
			return rollback(oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "inserting issued certificate %s", ids[0]))
		}
		if len(ids) == 1 && issuance.IssuerCertificateId != nil {
			issuerID, err := uuid.Parse(issuance.GetIssuerCertificateId())
			if err != nil {
				return rollback(certificate.ErrCertificateInvalidData.Wrap(ctx, err))
			}
			if err := s.db.InsertCertificateIssuer(dbCtx, sqlDB.CertificateIssuerToInsertParams(certificate.IssuerRecordToModel(ids[0], issuerID))); err != nil {
				return rollback(oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "linking certificate %s to issuer %s", ids[0], issuerID))
			}
		}
	}

	if authorityParams != nil {
		authorityParams.CertificateID = ids[0]
		if _, err := s.db.MassInsertCertificateAuthorityCertificateBatch(dbCtx, []sqlDB.MassInsertCertificateAuthorityCertificateBatchParams{*authorityParams}); err != nil {
			return rollback(oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "inserting certificate authority metadata for certificate %s", ids[0]))
		}
	}

	// certificate_ids powers indexed OCSP CertID lookups. Populate it on every
	// persisted certificate, not just bulk imports.
	if params, ok, err := certificateIDInsertParams(ids[0], cert.CertificateChain); err != nil {
		return rollback(certificate.ErrCertificateInvalidData.Wrap(ctx, err))
	} else if ok {
		if _, err := s.db.InsertCertificateIDs(dbCtx, params); err != nil {
			return rollback(oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "inserting certificate ids for certificate %s", ids[0]))
		}
	}

	if ownsTx {
		if err := tx.Commit(ctx); err != nil {
			return nil, oopsie.In(certificate.ServiceName).Wrap(ctx, err)
		}
		dbCtx = ctx
	}
	return s.GetCertificate(dbCtx, ids[0])
}

func (s *Store) certificateModels(ctx context.Context, cert *certificatePB.Certificate) ([]*sqlDB.Certificate, error) {
	models := make([]*sqlDB.Certificate, len(cert.CertificateChain))
	for i, artifact := range cert.CertificateChain {
		current := cert
		if i > 0 {
			id, err := sdk.ParseID(cert.ProviderId)
			if err != nil {
				return nil, err
			}
			provider := s.providers[id]
			if provider == nil {
				return nil, fmt.Errorf("certificate provider %q is not registered", id)
			}
			inspected, err := provider.InspectCertificate(ctx, &sdk.InspectCertificateRequest{CertificateChain: cert.CertificateChain[i:]})
			if err != nil {
				return nil, fmt.Errorf("inspect chain artifact %d: %w", i, err)
			}
			if inspected == nil {
				return nil, fmt.Errorf("provider returned no certificate for chain artifact %d", i)
			}
			current = proto.CloneOf(inspected)
			current.ProviderId = cert.ProviderId
			current.FingerprintSha256 = nil
		}
		model, err := certificate.RecordToModel(current, artifact)
		if err != nil {
			return nil, err
		}
		if fingerprinter, ok := s.providers[sdk.ID(cert.GetProviderId())].(sdk.PublicKeyFingerprinter); ok {
			fingerprint, err := fingerprinter.PublicKeyFingerprint(ctx, artifact)
			if err != nil {
				return nil, err
			}
			model.PublicKeyHash = utils.PGXText(&fingerprint)
		}
		models[i] = model
	}
	return models, nil
}

func (s *Store) GetCertificate(ctx context.Context, certificateID uuid.UUID) (*certificatePB.Certificate, error) {
	model, err := s.db.SelectCertificate(ctx, certificateID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, certificate.ErrCertificateNotFound.Wrapf(ctx, err, "selecting certificate %s", certificateID)
		}
		return nil, oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "selecting certificate %s", certificateID)
	}
	return s.selectCertificateRowToProto(ctx, model)
}

func (s *Store) GetCertificateByProviderSerial(ctx context.Context, providerID, serialNumber string) (*certificatePB.Certificate, error) {
	model, err := s.db.SelectCertificateByProviderSerial(ctx, sqlDB.SelectCertificateByProviderSerialParams{
		ProviderID:    providerID,
		SerialDisplay: serialNumber,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, certificate.ErrCertificateNotFound.Wrapf(ctx, err, "selecting certificate from provider %q with serial %q", providerID, serialNumber)
		}
		return nil, oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "selecting certificate from provider %q with serial %q", providerID, serialNumber)
	}
	return s.selectCertificateRowToProto(ctx, sqlDB.SelectCertificateRow(model))
}

func (s *Store) GetCertificateBySerialNumber(ctx context.Context, serialNumber string) (*certificatePB.Certificate, error) {
	model, err := s.db.SelectCertificateBySerialNumber(ctx, serialNumber)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, certificate.ErrCertificateNotFound.Wrapf(ctx, err, "selecting certificate with serial %q", serialNumber)
		}
		return nil, oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "selecting certificate with serial %q", serialNumber)
	}
	return s.selectCertificateRowToProto(ctx, sqlDB.SelectCertificateRow(model))
}

func (s *Store) GetIssuedCertificateByIssuerAndSerial(ctx context.Context, issuerID uuid.UUID, serialNumber string) (*certificatePB.Certificate, error) {
	ids, err := s.db.SelectIssuedCertificateIDsByIssuerAndSerial(ctx, sqlDB.SelectIssuedCertificateIDsByIssuerAndSerialParams{
		IssuedByCertificateAuthorityID: issuerID,
		SerialDisplay:                  serialNumber,
	})
	if err != nil {
		return nil, oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "selecting issued certificate by issuer and serial")
	}
	if len(ids) == 0 {
		return nil, certificate.ErrCertificateNotFound.Errorf(ctx, "issued certificate not found for issuer %s and serial %s", issuerID, serialNumber)
	}
	if len(ids) != 1 {
		return nil, certificate.ErrCertificateInvalidData.Errorf(ctx, "issuer %s and serial %s identify %d issued certificates", issuerID, serialNumber, len(ids))
	}
	return s.GetCertificate(ctx, ids[0])
}

func (s *Store) GetCertificatesByEndEntityID(ctx context.Context, endEntityID uuid.UUID) ([]*certificatePB.Certificate, error) {
	models, err := s.db.SelectCertificatesByEndEntityID(ctx, utils.PGXUUID(endEntityID))
	if err != nil {
		return nil, oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "selecting certificates for end entity %s", endEntityID)
	}
	result := make([]*certificatePB.Certificate, len(models))
	for i := range models {
		result[i], err = s.GetCertificate(ctx, models[i].ID)
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

func (s *Store) GetCertificatesByCertificateAuthorityID(ctx context.Context, certificateAuthorityID uuid.UUID) ([]*certificatePB.Certificate, error) {
	ids, err := s.db.SelectCertificateIDsByCertificateAuthorityID(ctx, certificateAuthorityID)
	if err != nil {
		return nil, oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "selecting certificates for certificate authority %s", certificateAuthorityID)
	}
	return s.getCertificates(ctx, ids)
}

func (s *Store) GetRevokedCertificatesByCertificateAuthorityID(ctx context.Context, certificateAuthorityID uuid.UUID) ([]*certificatePB.Certificate, error) {
	rows, err := s.db.SelectRevokedCertificateRecordsByCertificateAuthorityID(ctx, certificateAuthorityID)
	if err != nil {
		return nil, oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "selecting revoked certificates for certificate authority %s", certificateAuthorityID)
	}
	result := make([]*certificatePB.Certificate, 0, len(rows))
	for _, row := range rows {
		if row.CertificateID.Valid {
			cert, err := s.GetCertificate(ctx, row.CertificateID.UUID)
			if err != nil {
				return nil, err
			}
			result = append(result, cert)
			continue
		}

		c := &certificatePB.Certificate{
			SerialDisplay: row.SerialNumber,
		}
		if row.NotAfter.Valid {
			c.NotAfter = timestamppb.New(row.NotAfter.Time)
		}
		c.RevocationMetadata = &certificatePB.CertificateRevocationMetadata{
			RevokedAt:           timestamppb.New(row.RevokedAt.Time),
			RevocationReason:    row.RevocationReason,
			PartitionIdentifier: row.PartitionIdentifier,
		}
		result = append(result, c)
	}
	return result, nil
}

func (s *Store) getCertificates(ctx context.Context, ids []uuid.UUID) ([]*certificatePB.Certificate, error) {
	result := make([]*certificatePB.Certificate, len(ids))
	for i, id := range ids {
		cert, err := s.GetCertificate(ctx, id)
		if err != nil {
			return nil, err
		}
		result[i] = cert
	}
	return result, nil
}

func (s *Store) GetCertificateList(ctx context.Context, query *queryPB.PaginationRequest) ([]*certificatePB.Certificate, *queryPB.PaginationResponse, error) {
	joinConfig := &paginate.ExtendedJoinConfig{
		Joins: []string{
			"LEFT JOIN (SELECT certificate_id, certificate_id AS revocation_metadata FROM revocation_info WHERE certificate_id IS NOT NULL) ri ON ri.certificate_id = certificates.id",
			"LEFT JOIN issued_certificates ON issued_certificates.certificate_id = certificates.id AND issued_certificates.tenant_id = certificates.tenant_id",
		},
		AdditionalColumns: []string{
			"ri.revocation_metadata AS revocation_metadata",
			"issued_certificates.issued_by_certificate_authority_id AS issued_by_certificate_authority_id",
			"issued_certificates.issued_from_certificate_profile_id AS issued_from_certificate_profile_id",
			"issued_certificates.protocol_used AS protocol_used",
		},
		AdditionalColumnTypes: map[string]any{"ri.revocation_metadata": uuid.UUID{}, "issued_certificates.issued_by_certificate_authority_id": uuid.UUID{}, "issued_certificates.issued_from_certificate_profile_id": uuid.UUID{}},
	}

	data, pagination, err := paginate.ProtoPaginateExtended(
		ctx,
		s.db.Conn(),
		nil,
		"certificates",
		query,
		func(model *sqlDB.Certificate, _ map[string]any) (*certificatePB.Certificate, error) {
			return certificate.ModelToProto(model, nil, certificate.ModelMetadata{}, nil)
		},
		joinConfig,
	)
	if err != nil {
		return nil, nil, err
	}
	if err := s.hydrateCertificates(ctx, data); err != nil {
		return nil, nil, err
	}
	return data, pagination, nil
}

// hydrateCertificates fills in each certificate's chain and issuance metadata
// with two batch queries for the whole page instead of a SelectCertificate and
// recursive chain walk per certificate.
func (s *Store) hydrateCertificates(ctx context.Context, data []*certificatePB.Certificate) error {
	if len(data) == 0 {
		return nil
	}

	ids := make([]uuid.UUID, len(data))
	for i, cert := range data {
		ids[i] = cert.GetIdUUID()
	}

	rows, err := s.db.SelectCertificatesByIDs(ctx, ids)
	if err != nil {
		return oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "selecting %d certificates", len(ids))
	}
	rowsByID := make(map[uuid.UUID]sqlDB.SelectCertificateRow, len(rows))
	for _, row := range rows {
		rowsByID[row.Certificate.ID] = sqlDB.SelectCertificateRow(row)
	}

	chainRows, err := s.db.SelectCertificateChainsByIDs(ctx, ids)
	if err != nil {
		return oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "selecting chains for %d certificates", len(ids))
	}
	chainsByRoot := make(map[uuid.UUID][]sqlDB.SelectCertificateChainRow, len(ids))
	for _, row := range chainRows {
		chainsByRoot[row.RootID] = append(chainsByRoot[row.RootID],
			sqlDB.SelectCertificateChainRow{ID: row.ID, Format: row.Format, Data: row.Data})
	}

	for i, cert := range data {
		row, ok := rowsByID[cert.GetIdUUID()]
		if !ok {
			return certificate.ErrCertificateNotFound.Errorf(ctx, "certificate %s not found", cert.GetId())
		}
		data[i], err = certificateRowToProtoWithChain(ctx, row, chainsByRoot[cert.GetIdUUID()])
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) resolveSerialRevocation(ctx context.Context, request certificate.RevokeBySerialRequest) (sqlDB.UpsertCertificateRevocationParams, *certificatePB.Certificate, error) {
	ca, err := s.db.SelectCertificateAuthority(ctx, request.CertificateAuthorityID)
	if err != nil {
		return sqlDB.UpsertCertificateRevocationParams{}, nil, oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "selecting certificate authority %s", request.CertificateAuthorityID)
	}
	keyID, err := s.resolveRevocationKey(ctx, &ca.CertificateAuthority, request.KeyID, request.IssuerKeyHash)
	if err != nil {
		return sqlDB.UpsertCertificateRevocationParams{}, nil, err
	}

	serialNumber := utils.BigIntToPGXNumeric(certificate.SerialToNumeric(request.SerialNumber))
	ids, err := s.db.SelectCertificateIDsForRevocation(ctx, sqlDB.SelectCertificateIDsForRevocationParams{
		IssuerID: request.CertificateAuthorityID, SerialDisplay: request.SerialNumber, SerialNumberNumeric: serialNumber,
	})
	if err != nil {
		return sqlDB.UpsertCertificateRevocationParams{}, nil, oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "selecting certificate for serial %q", request.SerialNumber)
	}
	var cert *certificatePB.Certificate
	// CRLs publish serials across the logical CA, including certificates issued before key rollover.
	if len(ids) > 1 {
		return sqlDB.UpsertCertificateRevocationParams{}, nil, certificate.ErrCertificateInvalidData.Errorf(ctx, "certificate serial %q is ambiguous for certificate authority %s", request.SerialNumber, request.CertificateAuthorityID)
	}
	if len(ids) == 1 {
		cert, err = s.GetCertificate(ctx, ids[0])
		if err != nil {
			return sqlDB.UpsertCertificateRevocationParams{}, nil, err
		}
		issuance := cert.GetIssuanceMetadata()
		if issuedKey := issuance.GetIssuedByKeyIdUUID(); issuedKey != uuid.Nil {
			if issuedKey != keyID && issuance.GetIssuedByAlternativeKeyIdUUID().UUID != keyID {
				return sqlDB.UpsertCertificateRevocationParams{}, nil, certificate.ErrCertificateInvalidData.Errorf(ctx, "key %s did not issue certificate serial %q", keyID, request.SerialNumber)
			}
			keyID = issuedKey
		}
	}

	revokedAt := time.Now()
	if request.RevokedAt != nil {
		revokedAt = *request.RevokedAt
	}
	params := sqlDB.UpsertCertificateRevocationParams{
		CertificateAuthorityID: request.CertificateAuthorityID,
		KeyID:                  keyID,
		SerialNumber:           request.SerialNumber,
		SerialNumberNumeric:    serialNumber,
		RevokedAt:              utils.PGXTimestamptz(&revokedAt),
		RevocationReason:       request.RevocationReason,
	}
	if request.CertificateNotAfter != nil {
		params.NotAfter = utils.PGXTimestamptz(request.CertificateNotAfter)
	}
	if cert != nil {
		params.CertificateID = utils.PGXUUID(cert.GetIdUUID())
		params.SerialNumber = cert.SerialDisplay
		if issuance := cert.IssuanceMetadata; issuance != nil {
			params.PartitionIdentifier = issuance.PartitionIdentifier
		}
		if request.CertificateNotAfter == nil && cert.NotAfter != nil {
			notAfter := cert.NotAfter.AsTime()
			params.NotAfter = utils.PGXTimestamptz(&notAfter)
		}
	}
	return params, cert, nil
}

func certificateRevocationParams(cert *certificatePB.Certificate, revokedAt time.Time, reason string) sqlDB.UpsertCertificateRevocationParams {
	issuance := cert.IssuanceMetadata
	params := sqlDB.UpsertCertificateRevocationParams{
		CertificateAuthorityID: issuance.GetIssuedByCertificateAuthorityIdUUID(),
		KeyID:                  issuance.GetIssuedByKeyIdUUID(),
		CertificateID:          utils.PGXUUID(cert.GetIdUUID()),
		SerialNumber:           cert.SerialDisplay,
		SerialNumberNumeric:    utils.BigIntToPGXNumeric(certificate.SerialToNumeric(cert.SerialDisplay)),
		RevokedAt:              utils.PGXTimestamptz(&revokedAt),
		RevocationReason:       reason,
		PartitionIdentifier:    issuance.PartitionIdentifier,
	}
	if cert.NotAfter != nil {
		notAfter := cert.NotAfter.AsTime()
		params.NotAfter = utils.PGXTimestamptz(&notAfter)
	}
	return params
}

func (s *Store) applyRevocation(ctx context.Context, params sqlDB.UpsertCertificateRevocationParams, cert *certificatePB.Certificate) (bool, error) {
	if cert.GetRevocationMetadata() != nil {
		prior, err := s.db.SelectRevocationInfoByCertificateID(ctx, params.CertificateID)
		if err != nil {
			return false, oopsie.In(certificate.ServiceName).Wrap(ctx, err)
		}
		if prior.CertificateAuthorityID != params.CertificateAuthorityID {
			return false, certificate.ErrCertificateInvalidData.New(ctx, "recorded revocation issuer does not match certificate issuer")
		}
		// Reuse the row for certificates revoked before serial and key normalization.
		params.KeyID, params.SerialNumber = prior.KeyID, prior.SerialNumber
	}
	if item, ok := ctx.Value(approvedRevocationKey{}).(*authPB.WorkItem); ok {
		requestedAt := item.GetCreatedAt().AsTime()
		params.ApprovalRequestedAt = utils.PGXTimestamptz(&requestedAt)
	}
	count, err := s.db.UpsertCertificateRevocation(ctx, params)
	if err != nil {
		return false, oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "upserting revocation for certificate serial %q", params.SerialNumber)
	}
	return count != 0, nil
}

func (s *Store) resolveRevocationKey(ctx context.Context, ca *sqlDB.CertificateAuthority, requested uuid.NullUUID, issuerKeyHash string) (uuid.UUID, error) {
	if !requested.Valid && issuerKeyHash == "" {
		return uuid.Nil, certificate.ErrCertificateInvalidData.Public("keyId or issuerKeyHash is required to revoke a certificate by serial number").New(ctx, "missing revocation key selector")
	}

	// certificates may have been signed by keys that are no longer referenced on
	// the authority row (rollover retires them), so the allowed set is every key
	// the authority has ever used.
	keyIDs, err := s.db.SelectCertificateAuthorityKeyIDs(ctx, ca.ID)
	if err != nil {
		return uuid.Nil, oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "selecting keys for certificate authority %s", ca.ID)
	}
	allowed := make(map[uuid.UUID]struct{}, len(keyIDs))
	for _, keyID := range keyIDs {
		allowed[keyID] = struct{}{}
	}
	if requested.Valid {
		if _, ok := allowed[requested.UUID]; !ok {
			return uuid.Nil, certificate.ErrCertificateInvalidData.Errorf(ctx, "key %s does not belong to certificate authority %s", requested.UUID, ca.ID)
		}
		return requested.UUID, nil
	}
	keys, err := s.db.SelectKeysByPublicKeyHash(ctx, issuerKeyHash)
	if err != nil {
		return uuid.Nil, oopsie.In(certificate.ServiceName).Wrap(ctx, err)
	}
	var match uuid.UUID
	for _, key := range keys {
		if _, ok := allowed[key.ID]; !ok {
			continue
		}
		if match != uuid.Nil {
			return uuid.Nil, certificate.ErrCertificateInvalidData.Errorf(ctx, "issuer key hash %q is ambiguous", issuerKeyHash)
		}
		match = key.ID
	}
	if match == uuid.Nil {
		return uuid.Nil, certificate.ErrCertificateInvalidData.Errorf(ctx, "issuer key hash %q does not identify a certificate authority key", issuerKeyHash)
	}
	return match, nil
}

func (s *Store) selectCertificateRowToProto(ctx context.Context, model sqlDB.SelectCertificateRow) (*certificatePB.Certificate, error) {
	chainRows, err := s.db.SelectCertificateChain(ctx, model.Certificate.ID)
	if err != nil {
		return nil, oopsie.In(certificate.ServiceName).Wrapf(ctx, err, "selecting chain for certificate %s", model.Certificate.ID)
	}
	return certificateRowToProtoWithChain(ctx, model, chainRows)
}

// certificateRowToProtoWithChain converts a joined certificate row to its proto
// using already-fetched chain rows, so batch callers can hydrate many
// certificates without a chain query per certificate.
func certificateRowToProtoWithChain(ctx context.Context, model sqlDB.SelectCertificateRow, chainRows []sqlDB.SelectCertificateChainRow) (*certificatePB.Certificate, error) {
	metadata := certificate.ModelMetadata{
		RevokedAt:                     model.RevokedAt,
		RevocationReason:              model.RevocationReason,
		RevocationPartitionIdentifier: model.RevocationPartitionIdentifier,
		CertificateAuthorityID:        model.CertificateAuthorityID,
		Generation:                    model.Generation,
		AuthorityKeyID:                model.AuthorityKeyID,
		AuthorityAlternativeKeyID:     model.AuthorityAlternativeKeyID,
		ActivatedAt:                   model.ActivatedAt,
		RetiredAt:                     model.RetiredAt,
	}
	if len(chainRows) > 1 {
		metadata.IssuerCertificateID = utils.PGXUUID(chainRows[1].ID)
	}
	issued := certificate.BuildIssuedCertificateFromNullableFields(
		model.CertificateID,
		model.IssuedFromCertificateProfileID,
		model.EndEntityID,
		model.IssuedByCertificateAuthorityID,
		model.IssuedByKeyID,
		model.IssuedByAlternativeKeyID,
		model.ProtocolUsed,
		model.PartitionIdentifier,
		model.StatusUpdatedAt,
	)
	result, err := certificate.ModelToProto(&model.Certificate, issued, metadata, certificate.ChainArtifacts(chainRows))
	if err != nil {
		return nil, certificate.ErrCertificateInvalidData.Wrapf(ctx, err, "converting certificate %s", model.Certificate.ID)
	}
	return result, nil
}

func authorityCertificateParams(certificateID uuid.UUID, metadata *certificatePB.CertificateAuthorityMetadata) (*sqlDB.MassInsertCertificateAuthorityCertificateBatchParams, error) {
	if metadata.Generation > math.MaxInt64 {
		return nil, fmt.Errorf("certificate authority generation %d exceeds bigint range", metadata.Generation)
	}
	caID, err := uuid.Parse(metadata.CertificateAuthorityId)
	if err != nil {
		return nil, err
	}
	params := &sqlDB.MassInsertCertificateAuthorityCertificateBatchParams{
		CertificateID:          certificateID,
		CertificateAuthorityID: caID,
		AlternativeKeyID:       metadata.GetAlternativeKeyIdUUID(),
	}
	if metadata.Generation > 0 {
		params.Generation = pgtype.Int8{Int64: int64(metadata.Generation), Valid: true}
	}
	if metadata.KeyId != "" {
		keyID, err := uuid.Parse(metadata.KeyId)
		if err != nil {
			return nil, err
		}
		params.KeyID = utils.PGXUUID(keyID)
	}
	if metadata.ActivatedAt != nil {
		activatedAt := metadata.ActivatedAt.AsTime()
		params.ActivatedAt = utils.PGXTimestamptz(&activatedAt)
	}
	if metadata.RetiredAt != nil {
		retiredAt := metadata.RetiredAt.AsTime()
		params.RetiredAt = utils.PGXTimestamptz(&retiredAt)
	}
	return params, nil
}
