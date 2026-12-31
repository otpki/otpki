package certificateauthority

import (
	"errors"
	"math/big"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/google/uuid"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	revocationListPB "github.com/otpki/otpki/gen/otpki/common/core/revocation_list/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/pkg/pgx/utils"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func ProtoToModel(ca *caPB.CertificateAuthority) (*sqlDB.CertificateAuthority, error) {
	providerConfig, err := marshalAny(ca.GetProviderConfig())
	if err != nil {
		return nil, err
	}
	return &sqlDB.CertificateAuthority{
		ID:                                ca.GetIdUUID(),
		Name:                              ca.GetName(),
		Description:                       ca.GetDescription(),
		Status:                            int32(ca.GetStatus()),
		Key:                               ca.GetKeyIdUUID(),
		AlternativeKey:                    ca.GetAlternativeKeyIdUUID(),
		RolloverKey:                       ca.GetRolloverKeyIdUUID(),
		RolloverAlternativeKey:            ca.GetRolloverAlternativeKeyIdUUID(),
		Issuer:                            int32(ca.GetIssuer()),
		IssuerCertificateAuthorityID:      ca.GetIssuerCertificateAuthorityIdUUID(),
		CertificateProfileID:              ca.GetCertificateProfileIdUUID(),
		EphemeralEndEntity:                ca.GetEphemeralEndEntity(),
		EphemeralCertificate:              ca.GetEphemeralCertificate(),
		LeaveEndEntityUnfinished:          ca.GetLeaveEndEntityUnfinished(),
		RejectKeyReuse:                    ca.GetRejectKeyReuse(),
		EnforceUniquePublicKeys:           ca.GetEnforceUniquePublicKeys(),
		AddEditEndEntityApprovalProfileID: ca.GetAddEditEndEntityApprovalProfileIdUUID(),
		RevocationApprovalProfileID:       ca.GetRevocationApprovalProfileIdUUID(),
		CaActivationApprovalProfileID:     ca.GetCaActivationApprovalProfileIdUUID(),
		KeyRecoveryApprovalProfileID:      ca.GetKeyRecoveryApprovalProfileIdUUID(),
		RevocationReason:                  ca.GetRevocationReason(),
		RevokedAt:                         utils.PGXTimestamptz(timestampTime(ca.GetRevokedAt())),
		CreatedAt:                         utils.PGXTimestamptz(timestampTime(ca.GetCreatedAt())),
		UpdatedAt:                         utils.PGXTimestamptz(timestampTime(ca.GetUpdatedAt())),
		ProviderID:                        ca.GetProviderId(),
		ProviderConfig:                    providerConfig,
	}, nil
}

func ModelToProto(model *sqlDB.CertificateAuthority, publisherIDs []uuid.UUID) (*caPB.CertificateAuthority, error) {
	providerConfig, err := unmarshalAny(model.ProviderConfig)
	if err != nil {
		return nil, err
	}
	native := &caPB.CertificateAuthorityNative{
		Id:                                model.ID,
		Name:                              model.Name,
		Description:                       model.Description,
		Status:                            caPB.CertificateAuthorityStatus(model.Status),
		KeyId:                             model.Key,
		AlternativeKeyId:                  model.AlternativeKey,
		RolloverKeyId:                     model.RolloverKey,
		RolloverAlternativeKeyId:          model.RolloverAlternativeKey,
		CreatedAt:                         model.CreatedAt.Time,
		UpdatedAt:                         model.UpdatedAt.Time,
		Issuer:                            caPB.CertificateAuthorityIssuer(model.Issuer),
		IssuerCertificateAuthorityId:      model.IssuerCertificateAuthorityID,
		CertificateProfileId:              model.CertificateProfileID,
		EphemeralEndEntity:                model.EphemeralEndEntity,
		EphemeralCertificate:              model.EphemeralCertificate,
		LeaveEndEntityUnfinished:          model.LeaveEndEntityUnfinished,
		RejectKeyReuse:                    model.RejectKeyReuse,
		EnforceUniquePublicKeys:           model.EnforceUniquePublicKeys,
		AddEditEndEntityApprovalProfileId: model.AddEditEndEntityApprovalProfileID,
		RevocationApprovalProfileId:       model.RevocationApprovalProfileID,
		CaActivationApprovalProfileId:     model.CaActivationApprovalProfileID,
		KeyRecoveryApprovalProfileId:      model.KeyRecoveryApprovalProfileID,
		PublisherIds:                      publisherIDs,
		RevocationReason:                  model.RevocationReason,
		ProviderId:                        model.ProviderID,
		ProviderConfig:                    providerConfig,
	}
	if model.RevokedAt.Valid {
		native.RevokedAt = timestamppb.New(model.RevokedAt.Time)
	}
	return native.ToProto()
}

func marshalAny(value *anypb.Any) ([]byte, error) {
	if value == nil {
		return []byte{}, nil
	}
	return proto.Marshal(value)
}

func unmarshalAny(data []byte) (*anypb.Any, error) {
	if len(data) == 0 {
		return nil, nil
	}
	value := new(anypb.Any)
	if err := proto.Unmarshal(data, value); err != nil {
		return nil, err
	}
	return value, nil
}

func timestampTime(value *timestamppb.Timestamp) *time.Time {
	if value == nil {
		return nil
	}
	result := value.AsTime()
	return &result
}

// RevocationListx509ToProto converts a parsed x509.RevocationList into a core
// RevocationList protobuf. Because the x509 form has only the raw DER, the
// resulting message has a minimal artifact; the caller is responsible for any
// additional CA or numbering context.
func RevocationListx509ToProto(crl *x509.RevocationList) *revocationListPB.RevocationList {
	if crl == nil {
		return nil
	}
	return &revocationListPB.RevocationList{
		Artifact: &caPB.CertificateAuthorityArtifact{
			Format: "x509-der",
			Data:   crl.Raw,
		},
		ThisUpdate: timestamppb.New(crl.ThisUpdate),
		NextUpdate: timestamppb.New(crl.NextUpdate),
	}
}

// RecordToModel converts a RevocationList protobuf into a database model.
func RecordToModel(list *revocationListPB.RevocationList) (*sqlDB.RevocationList, error) {
	if list == nil {
		return nil, errors.New("revocation list is nil")
	}
	artifact, err := proto.Marshal(list.GetArtifact())
	if err != nil {
		return nil, err
	}
	number, ok := new(big.Int).SetString(list.GetNumber(), 10)
	if !ok {
		return nil, errors.New("invalid revocation list number")
	}
	model := &sqlDB.RevocationList{
		Artifact:               artifact,
		CertificateAuthorityID: list.GetCertificateAuthorityIdUUID(),
		Number:                 utils.BigIntToPGXNumeric(number),
		IsDelta:                list.GetIsDelta(),
		SigningKeyID:           list.GetSigningKeyIdUUID(),
		PartitionIdentifier:    list.GetPartitionIdentifier(),
		ThisUpdate:             utils.PGXTimestamptz(timestampTime(list.GetThisUpdate())),
		NextUpdate:             utils.PGXTimestamptz(timestampTime(list.GetNextUpdate())),
	}
	if list.GetBaseNumber() != "" {
		base, ok := new(big.Int).SetString(list.GetBaseNumber(), 10)
		if !ok {
			return nil, errors.New("invalid base revocation list number")
		}
		model.BaseCrlNumber = utils.BigIntToPGXNumeric(base)
	}
	return model, nil
}
