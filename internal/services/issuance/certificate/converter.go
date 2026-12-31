package certificate

import (
	"crypto/sha1" // #nosec G505 -- Legacy SHA-1 thumbprint lookups remain supported alongside stored SHA-256 fingerprints.
	"crypto/sha256"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/pkg/pgx/utils"
	"github.com/samber/oops"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type ModelMetadata struct {
	RevokedAt                     pgtype.Timestamptz
	RevocationReason              pgtype.Text
	RevocationPartitionIdentifier pgtype.Text
	IssuerCertificateID           uuid.NullUUID
	CertificateAuthorityID        uuid.NullUUID
	Generation                    pgtype.Int8
	AuthorityKeyID                uuid.NullUUID
	AuthorityAlternativeKeyID     uuid.NullUUID
	ActivatedAt                   pgtype.Timestamptz
	RetiredAt                     pgtype.Timestamptz
}

// RecordToModel converts a Certificate protobuf and artifact into a database model.
func RecordToModel(cert *certificatePB.Certificate, artifact *caPB.CertificateAuthorityArtifact) (*sqlDB.Certificate, error) {
	if artifact == nil || artifact.GetFormat() == "" || len(artifact.GetData()) == 0 {
		return nil, oops.Errorf("certificate artifact format and data are required")
	}
	fingerprint256 := sha256.Sum256(artifact.Data)
	fingerprint1 := sha1.Sum(artifact.Data) // #nosec G401 -- Preserve the legacy SHA-1 lookup field; SHA-256 is computed and stored alongside it.
	model := &sqlDB.Certificate{
		ProviderID:        cert.GetProviderId(),
		Format:            artifact.GetFormat(),
		Data:              artifact.GetData(),
		FingerprintSha256: fingerprint256[:],
		FingerprintSha1:   fingerprint1[:],
	}
	if len(cert.GetFingerprintSha256()) == sha256.Size {
		model.FingerprintSha256 = cert.GetFingerprintSha256()
	}
	providerMetadata, err := proto.Marshal(cert.GetProviderMetadata())
	if err != nil {
		return nil, err
	}
	if providerMetadata == nil {
		providerMetadata = []byte{}
	}
	model.ProviderMetadata = providerMetadata
	model.DisplayName = cert.GetDisplayName()
	model.SerialDisplay = cert.GetSerialDisplay()
	model.SerialNumberNumeric = utils.BigIntToPGXNumeric(SerialToNumeric(cert.GetSerialDisplay()))
	model.SubjectDisplay = cert.GetSubjectDisplay()
	model.IssuerDisplay = cert.GetIssuerDisplay()
	if cert.NotBefore != nil {
		notBefore := cert.NotBefore.AsTime()
		model.NotBefore = utils.PGXTimestamptz(&notBefore)
	}
	if cert.NotAfter != nil {
		notAfter := cert.NotAfter.AsTime()
		model.NotAfter = utils.PGXTimestamptz(&notAfter)
	}
	return model, nil
}

// IssuedCertificateRecordToModel converts CertificateIssuanceMetadata into an IssuedCertificate model.
func IssuedCertificateRecordToModel(certificateID uuid.UUID, metadata *certificatePB.CertificateIssuanceMetadata) (*sqlDB.IssuedCertificate, error) {
	if metadata == nil {
		return nil, oops.Errorf("certificate issuance metadata is required")
	}
	return &sqlDB.IssuedCertificate{
		CertificateID:                  certificateID,
		IssuedFromCertificateProfileID: metadata.GetIssuedFromCertificateProfileIdUUID(),
		EndEntityID:                    metadata.GetEndEntityIdUUID(),
		IssuedByCertificateAuthorityID: metadata.GetIssuedByCertificateAuthorityIdUUID(),
		IssuedByKeyID:                  metadata.GetIssuedByKeyIdUUID(),
		IssuedByAlternativeKeyID:       metadata.GetIssuedByAlternativeKeyIdUUID(),
		ProtocolUsed:                   int32(metadata.ProtocolUsed),
		PartitionIdentifier:            metadata.GetPartitionIdentifier(),
	}, nil
}

// BuildIssuedCertificateFromNullableFields builds an IssuedCertificate from a
// certificate lookup row, or returns nil when the certificate was never issued.
func BuildIssuedCertificateFromNullableFields(
	certificateID uuid.NullUUID,
	issuedFromCertificateProfileID uuid.NullUUID,
	endEntityID uuid.NullUUID,
	issuedByCertificateAuthorityID uuid.NullUUID,
	issuedByKeyID uuid.NullUUID,
	issuedByAlternativeKeyID uuid.NullUUID,
	protocolUsed int32,
	partitionIdentifier string,
	statusUpdatedAt pgtype.Timestamptz,
) *sqlDB.IssuedCertificate {
	if !certificateID.Valid {
		return nil
	}
	return &sqlDB.IssuedCertificate{
		CertificateID:                  certificateID.UUID,
		IssuedFromCertificateProfileID: issuedFromCertificateProfileID.UUID,
		EndEntityID:                    endEntityID,
		IssuedByCertificateAuthorityID: issuedByCertificateAuthorityID.UUID,
		IssuedByKeyID:                  issuedByKeyID.UUID,
		IssuedByAlternativeKeyID:       issuedByAlternativeKeyID,
		ProtocolUsed:                   protocolUsed,
		PartitionIdentifier:            partitionIdentifier,
		StatusUpdatedAt:                statusUpdatedAt,
	}
}

// IssuerRecordToModel builds a CertificateIssuer relationship model.
func IssuerRecordToModel(certificateID, issuerCertificateID uuid.UUID) *sqlDB.CertificateIssuer {
	return &sqlDB.CertificateIssuer{
		CertificateID:       certificateID,
		IssuerCertificateID: issuerCertificateID,
	}
}

// ChainArtifacts converts certificate chain rows into proto artifacts.
func ChainArtifacts(rows []sqlDB.SelectCertificateChainRow) []*caPB.CertificateAuthorityArtifact {
	result := make([]*caPB.CertificateAuthorityArtifact, len(rows))
	for i, row := range rows {
		result[i] = &caPB.CertificateAuthorityArtifact{Format: row.Format, Data: row.Data}
	}
	return result
}

func ModelToProto(c *sqlDB.Certificate, issued *sqlDB.IssuedCertificate, metadata ModelMetadata, chain []*caPB.CertificateAuthorityArtifact) (*certificatePB.Certificate, error) {
	if c == nil {
		return nil, oops.Errorf("certificate model is nil")
	}

	var providerMetadata *anypb.Any
	if len(c.ProviderMetadata) > 0 {
		providerMetadata = &anypb.Any{}
		if err := proto.Unmarshal(c.ProviderMetadata, providerMetadata); err != nil {
			return nil, err
		}
	}

	if len(chain) == 0 {
		chain = []*caPB.CertificateAuthorityArtifact{{
			Format: c.Format,
			Data:   c.Data,
		}}
	}

	result := &certificatePB.Certificate{
		Id:                c.ID.String(),
		ProviderId:        c.ProviderID,
		ProviderMetadata:  providerMetadata,
		CertificateChain:  chain,
		FingerprintSha256: c.FingerprintSha256,
		DisplayName:       c.DisplayName,
		SerialDisplay:     c.SerialDisplay,
		SubjectDisplay:    c.SubjectDisplay,
		IssuerDisplay:     c.IssuerDisplay,
	}
	if c.NotBefore.Valid {
		result.NotBefore = timestamppb.New(c.NotBefore.Time)
	}
	if c.NotAfter.Valid {
		result.NotAfter = timestamppb.New(c.NotAfter.Time)
	}
	if c.CreatedAt.Valid {
		result.CreatedAt = timestamppb.New(c.CreatedAt.Time)
	}
	if c.UpdatedAt.Valid {
		result.UpdatedAt = timestamppb.New(c.UpdatedAt.Time)
	}

	if issued != nil && issued.CertificateID != uuid.Nil {
		issuance := &certificatePB.CertificateIssuanceMetadata{
			IssuedFromCertificateProfileId: issued.IssuedFromCertificateProfileID.String(),
			IssuedByCertificateAuthorityId: issued.IssuedByCertificateAuthorityID.String(),
			IssuedByKeyId:                  issued.IssuedByKeyID.String(),
			ProtocolUsed:                   certificatePB.IssuingProtocol(issued.ProtocolUsed),
			PartitionIdentifier:            issued.PartitionIdentifier,
		}
		if issued.EndEntityID.Valid {
			issuance.EndEntityId = new(issued.EndEntityID.UUID.String())
		}
		if issued.IssuedByAlternativeKeyID.Valid {
			issuance.IssuedByAlternativeKeyId = new(issued.IssuedByAlternativeKeyID.UUID.String())
		}
		if metadata.IssuerCertificateID.Valid {
			issuance.IssuerCertificateId = new(metadata.IssuerCertificateID.UUID.String())
		}
		result.IssuanceMetadata = issuance
	}

	if metadata.RevokedAt.Valid {
		result.RevocationMetadata = &certificatePB.CertificateRevocationMetadata{
			RevokedAt:           timestamppb.New(metadata.RevokedAt.Time),
			RevocationReason:    metadata.RevocationReason.String,
			PartitionIdentifier: metadata.RevocationPartitionIdentifier.String,
		}
	}

	if metadata.CertificateAuthorityID.Valid {
		authority := &certificatePB.CertificateAuthorityMetadata{
			CertificateAuthorityId: metadata.CertificateAuthorityID.UUID.String(),
		}
		if metadata.Generation.Valid && metadata.Generation.Int64 > 0 {
			authority.Generation = uint64(metadata.Generation.Int64)
		}
		if metadata.AuthorityKeyID.Valid {
			authority.KeyId = metadata.AuthorityKeyID.UUID.String()
		}
		if metadata.AuthorityAlternativeKeyID.Valid {
			authority.AlternativeKeyId = new(metadata.AuthorityAlternativeKeyID.UUID.String())
		}
		if metadata.ActivatedAt.Valid {
			authority.ActivatedAt = timestamppb.New(metadata.ActivatedAt.Time)
		}
		if metadata.RetiredAt.Valid {
			authority.RetiredAt = timestamppb.New(metadata.RetiredAt.Time)
		}
		result.AuthorityMetadata = authority
	}

	return result, nil
}
