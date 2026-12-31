package local

import (
	"context"
	"crypto"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/certificateid"
	"github.com/otpki/otpki/pkg/converters"
	"github.com/otpki/otpki/pkg/pgx/utils"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"google.golang.org/protobuf/proto"
)

func (s *Store) ImportCertificates(ctx context.Context, page []*certificatePB.Certificate, _ bool) (int64, error) {
	certificates := make([]sqlDB.MassInsertCertificateBatchParams, 0, len(page))
	issuedCertificates := make([]sqlDB.MassInsertIssuedCertificateBatchParams, 0, len(page))
	authorityCertificates := make([]sqlDB.MassInsertCertificateAuthorityCertificateBatchParams, 0, len(page))
	certificateIDs := make([]sqlDB.MassInsertCertificateIDBatchParams, 0, len(page))
	revocations := make([]sqlDB.MassInsertRevocationInfoBatchParams, 0, len(page))
	issuers := make([]sqlDB.MassInsertCertificateIssuerBatchParams, 0, len(page))

	signingKeys := make(map[uuid.UUID]crypto.PublicKey)
	for _, cert := range page {
		cert, err := s.inspectImportedCertificate(ctx, cert, signingKeys)
		if err != nil {
			return 0, certificate.ErrCertificateInvalidData.Public(err.Error()).Wrap(ctx, err)
		}
		certificateParams, err := certificateImportParams(cert)
		if err != nil {
			return 0, certificate.ErrCertificateInvalidData.Wrap(ctx, err)
		}
		certificates = append(certificates, *certificateParams)

		if cert.IssuanceMetadata != nil {
			issuedModel, err := certificate.IssuedCertificateRecordToModel(cert.GetIdUUID(), cert.IssuanceMetadata)
			if err != nil {
				return 0, certificate.ErrCertificateInvalidData.Wrap(ctx, err)
			}
			statusUpdatedAt := time.Now()
			issuedModel.StatusUpdatedAt = utils.PGXTimestamptz(&statusUpdatedAt)
			issuedCertificates = append(issuedCertificates, sqlDB.MassInsertIssuedCertificateBatchParams{
				CertificateID:                  issuedModel.CertificateID,
				IssuedFromCertificateProfileID: issuedModel.IssuedFromCertificateProfileID,
				EndEntityID:                    issuedModel.EndEntityID,
				IssuedByCertificateAuthorityID: issuedModel.IssuedByCertificateAuthorityID,
				IssuedByKeyID:                  issuedModel.IssuedByKeyID,
				IssuedByAlternativeKeyID:       issuedModel.IssuedByAlternativeKeyID,
				ProtocolUsed:                   issuedModel.ProtocolUsed,
				PartitionIdentifier:            issuedModel.PartitionIdentifier,
				StatusUpdatedAt:                issuedModel.StatusUpdatedAt,
			})
		}

		if cert.AuthorityMetadata != nil {
			authorityParams, err := authorityCertificateParams(cert.GetIdUUID(), cert.AuthorityMetadata)
			if err != nil {
				return 0, certificate.ErrCertificateInvalidData.Wrap(ctx, err)
			}
			authorityCertificates = append(authorityCertificates, *authorityParams)
		}

		ids, ok, err := certificateIDParams(cert)
		if err != nil {
			return 0, certificate.ErrCertificateInvalidData.Wrap(ctx, err)
		}
		if ok {
			certificateIDs = append(certificateIDs, ids...)
		}

		rev, err := revocationParams(ctx, cert)
		if err != nil {
			return 0, certificate.ErrCertificateInvalidData.Public(err.Error()).Wrap(ctx, err)
		}
		if rev != nil {
			revocations = append(revocations, *rev)
		}

		if cert.IssuanceMetadata != nil && cert.IssuanceMetadata.IssuerCertificateId != nil {
			issuerID, err := uuid.Parse(cert.IssuanceMetadata.GetIssuerCertificateId())
			if err != nil {
				return 0, certificate.ErrCertificateInvalidData.Wrapf(ctx, err, "invalid issuer certificate ID for certificate %s", cert.GetId())
			}
			issuers = append(issuers, sqlDB.MassInsertCertificateIssuerBatchParams{
				CertificateID:       cert.GetIdUUID(),
				IssuerCertificateID: issuerID,
			})
		}
	}

	n, err := s.db.MassInsertCertificateBatch(ctx, certificates)
	if err != nil {
		return 0, err
	}
	if len(issuers) > 0 {
		if _, err := s.db.MassInsertCertificateIssuerBatch(ctx, issuers); err != nil {
			return 0, err
		}
	}
	if len(issuedCertificates) > 0 {
		if _, err := s.db.MassInsertIssuedCertificateBatch(ctx, issuedCertificates); err != nil {
			return 0, err
		}
	}
	if len(authorityCertificates) > 0 {
		if _, err := s.db.MassInsertCertificateAuthorityCertificateBatch(ctx, authorityCertificates); err != nil {
			return 0, err
		}
	}
	if len(certificateIDs) > 0 {
		if _, err := s.db.MassInsertCertificateIDBatch(ctx, certificateIDs); err != nil {
			return 0, err
		}
	}
	if len(revocations) > 0 {
		if _, err := s.db.MassInsertRevocationInfoBatch(ctx, revocations); err != nil {
			return 0, err
		}
	}
	return n, nil
}

func (s *Store) ExportCertificates(ctx context.Context, query *queryv1.PaginationRequest) ([]*certificatePB.Certificate, *queryv1.PaginationResponse, error) {
	return s.GetCertificateList(ctx, query)
}

func (s *Store) inspectImportedCertificate(ctx context.Context, cert *certificatePB.Certificate, signingKeys map[uuid.UUID]crypto.PublicKey) (*certificatePB.Certificate, error) {
	if cert.GetIdUUID() == uuid.Nil || len(cert.GetCertificateChain()) == 0 {
		return nil, fmt.Errorf("certificate ID and chain are required")
	}
	id, err := sdk.ParseID(cert.GetProviderId())
	if err != nil {
		return nil, err
	}
	provider := s.providers[id]
	if provider == nil {
		return nil, fmt.Errorf("certificate provider %q is not registered", id)
	}
	chain := cert.GetCertificateChain()
	var leaf *certificatePB.Certificate
	for i := range chain {
		inspected, err := provider.InspectCertificate(ctx, &sdk.InspectCertificateRequest{CertificateChain: chain[i:]})
		if err != nil {
			return nil, fmt.Errorf("certificate %s chain artifact %d: %w", cert.GetId(), i, err)
		}
		if inspected == nil {
			return nil, fmt.Errorf("provider returned no certificate for %s chain artifact %d", cert.GetId(), i)
		}
		if i == 0 {
			leaf = inspected
		}
	}
	if id.String() == "x509" {
		if revocation := cert.GetRevocationMetadata(); revocation != nil {
			if _, err := converters.X509RevocationReasonCode(revocation.GetRevocationReason()); err != nil {
				return nil, fmt.Errorf("certificate %s: %w", cert.GetId(), err)
			}
		}
		if issuance := cert.GetIssuanceMetadata(); issuance != nil {
			if err := s.verifyImportedX509Signature(ctx, chain[0], issuance.GetIssuedByKeyIdUUID(), signingKeys); err != nil {
				return nil, fmt.Errorf("certificate %s: %w", cert.GetId(), err)
			}
		}
	}

	model := proto.CloneOf(cert)
	model.DisplayName = leaf.GetDisplayName()
	model.SerialDisplay = leaf.GetSerialDisplay()
	model.SubjectDisplay = leaf.GetSubjectDisplay()
	model.IssuerDisplay = leaf.GetIssuerDisplay()
	model.FingerprintSha256 = leaf.GetFingerprintSha256()
	model.NotBefore = leaf.GetNotBefore()
	model.NotAfter = leaf.GetNotAfter()
	return model, nil
}

func (s *Store) verifyImportedX509Signature(ctx context.Context, artifact *caPB.CertificateAuthorityArtifact, keyID uuid.UUID, signingKeys map[uuid.UUID]crypto.PublicKey) error {
	publicKey, ok := signingKeys[keyID]
	if !ok {
		row, err := s.db.SelectKey(ctx, keyID)
		if err != nil {
			return fmt.Errorf("cannot read declared signing key %s: %w", keyID, err)
		}
		block, _ := pem.Decode(row.PublicKeyData)
		if block == nil || block.Type != "PUBLIC KEY" {
			return fmt.Errorf("invalid public key PEM for signing key %s", keyID)
		}
		publicKey, err = x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return fmt.Errorf("parse signing key %s: %w", keyID, err)
		}
		signingKeys[keyID] = publicKey
	}

	der, ok := artifactToDER(artifact)
	if !ok {
		return fmt.Errorf("invalid X.509 certificate artifact")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	// Check the signature independent of current validity and permit historical SHA-1 signatures.
	issuer := &x509.Certificate{PublicKey: publicKey}
	if err := issuer.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return fmt.Errorf("signature does not verify with declared signing key %s: %w", keyID, err)
	}
	return nil
}

func certificateImportParams(cert *certificatePB.Certificate) (*sqlDB.MassInsertCertificateBatchParams, error) {
	if cert == nil || cert.GetIdUUID() == uuid.Nil || len(cert.CertificateChain) == 0 {
		return nil, fmt.Errorf("certificate ID and chain are required")
	}
	artifact := cert.CertificateChain[0]
	model, err := certificate.RecordToModel(cert, artifact)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	createdAt := pgtype.Timestamptz{Time: now, Valid: true}
	if cert.CreatedAt != nil {
		value := cert.CreatedAt.AsTime()
		createdAt = utils.PGXTimestamptz(&value)
	}
	updatedAt := pgtype.Timestamptz{Time: now, Valid: true}
	if cert.UpdatedAt != nil {
		value := cert.UpdatedAt.AsTime()
		updatedAt = utils.PGXTimestamptz(&value)
	}
	return &sqlDB.MassInsertCertificateBatchParams{
		ID:                  cert.GetIdUUID(),
		CreatedAt:           createdAt,
		UpdatedAt:           updatedAt,
		ProviderID:          model.ProviderID,
		ProviderMetadata:    model.ProviderMetadata,
		Format:              model.Format,
		Data:                model.Data,
		FingerprintSha256:   model.FingerprintSha256,
		FingerprintSha1:     model.FingerprintSha1,
		DisplayName:         model.DisplayName,
		SerialDisplay:       model.SerialDisplay,
		SerialNumberNumeric: model.SerialNumberNumeric,
		SubjectDisplay:      model.SubjectDisplay,
		IssuerDisplay:       model.IssuerDisplay,
		NotBefore:           model.NotBefore,
		NotAfter:            model.NotAfter,
	}, nil
}

func certificateIDParams(cert *certificatePB.Certificate) ([]sqlDB.MassInsertCertificateIDBatchParams, bool, error) {
	if cert == nil || len(cert.CertificateChain) == 0 {
		return nil, false, nil
	}

	leafDER, ok := artifactToDER(cert.CertificateChain[0])
	if !ok {
		return nil, false, nil
	}

	var chainDER [][]byte
	if len(cert.CertificateChain) > 1 {
		issuerDER, ok := artifactToDER(cert.CertificateChain[1])
		if !ok {
			return nil, false, nil
		}
		chainDER = [][]byte{issuerDER}
	}

	ids, err := certificateid.FromCertificateAndChain(cert.GetIdUUID(), leafDER, chainDER)
	if err != nil {
		return nil, false, err
	}
	return ids, true, nil
}

// certificateIDInsertParams adapts the CertID batch rows into the unnest-array
// shape used by InsertCertificateIDs on the single-certificate persist path.
func certificateIDInsertParams(certificateID uuid.UUID, chain []*caPB.CertificateAuthorityArtifact) (sqlDB.InsertCertificateIDsParams, bool, error) {
	var empty sqlDB.InsertCertificateIDsParams
	if len(chain) == 0 {
		return empty, false, nil
	}

	leafDER, ok := artifactToDER(chain[0])
	if !ok {
		return empty, false, nil
	}

	var chainDER [][]byte
	if len(chain) > 1 {
		issuerDER, ok := artifactToDER(chain[1])
		if !ok {
			return empty, false, nil
		}
		chainDER = [][]byte{issuerDER}
	}

	ids, err := certificateid.FromCertificateAndChain(certificateID, leafDER, chainDER)
	if err != nil {
		return empty, false, err
	}
	params := sqlDB.InsertCertificateIDsParams{CertificateID: certificateID}
	for _, id := range ids {
		params.HashAlgorithms = append(params.HashAlgorithms, id.HashAlgorithm)
		params.IssuerNameHashes = append(params.IssuerNameHashes, id.IssuerNameHash)
		params.IssuerKeyHashes = append(params.IssuerKeyHashes, id.IssuerKeyHash)
		params.SerialNumbers = append(params.SerialNumbers, id.SerialNumber)
	}
	return params, true, nil
}

func revocationParams(ctx context.Context, cert *certificatePB.Certificate) (*sqlDB.MassInsertRevocationInfoBatchParams, error) {
	if cert.GetRevocationMetadata() == nil {
		return nil, nil
	}

	if cert.GetRevocationMetadata().GetRevokedAt() == nil {
		return nil, fmt.Errorf("revocation metadata requires a revocation timestamp")
	}

	var caID, keyID uuid.UUID
	switch {
	case cert.IssuanceMetadata != nil:
		issuance := cert.IssuanceMetadata
		parsed, err := uuid.Parse(issuance.IssuedByCertificateAuthorityId)
		if err != nil {
			return nil, certificate.ErrCertificateInvalidData.Wrapf(ctx, err, "invalid issued-by CA ID")
		}
		caID = parsed

		parsed, err = uuid.Parse(issuance.IssuedByKeyId)
		if err != nil {
			return nil, certificate.ErrCertificateInvalidData.Wrapf(ctx, err, "invalid issued-by key ID")
		}
		keyID = parsed
	case cert.AuthorityMetadata != nil:
		authority := cert.AuthorityMetadata
		parsed, err := uuid.Parse(authority.CertificateAuthorityId)
		if err != nil {
			return nil, certificate.ErrCertificateInvalidData.Wrapf(ctx, err, "invalid authority CA ID")
		}
		caID = parsed

		parsed, err = uuid.Parse(authority.KeyId)
		if err != nil {
			return nil, certificate.ErrCertificateInvalidData.Wrapf(ctx, err, "invalid authority key ID")
		}
		keyID = parsed
	default:
		return nil, fmt.Errorf("revocation metadata requires issuance or authority metadata")
	}

	revocation := cert.RevocationMetadata
	revokedAt := revocation.RevokedAt.AsTime()
	updatedAt := time.Now()
	params := sqlDB.MassInsertRevocationInfoBatchParams{
		CertificateAuthorityID: caID,
		KeyID:                  keyID,
		CertificateID:          utils.PGXUUID(cert.GetIdUUID()),
		SerialNumber:           cert.SerialDisplay,
		SerialNumberNumeric:    utils.BigIntToPGXNumeric(certificate.SerialToNumeric(cert.SerialDisplay)),
		RevokedAt:              utils.PGXTimestamptz(&revokedAt),
		RevocationReason:       revocation.RevocationReason,
		PartitionIdentifier:    revocation.PartitionIdentifier,
		UpdatedAt:              utils.PGXTimestamptz(&updatedAt),
	}
	if cert.NotAfter != nil {
		notAfter := cert.NotAfter.AsTime()
		params.NotAfter = utils.PGXTimestamptz(&notAfter)
	}
	return &params, nil
}

func artifactToDER(artifact *caPB.CertificateAuthorityArtifact) ([]byte, bool) {
	if artifact == nil || len(artifact.Data) == 0 {
		return nil, false
	}

	// Already DER?
	if _, err := x509.ParseCertificate(artifact.Data); err == nil {
		return artifact.Data, true
	}

	// Try PEM.
	block, _ := pem.Decode(artifact.Data)
	if block != nil && block.Type == "CERTIFICATE" {
		if _, err := x509.ParseCertificate(block.Bytes); err == nil {
			return block.Bytes, true
		}
	}

	return nil, false
}
