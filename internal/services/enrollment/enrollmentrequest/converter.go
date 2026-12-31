package enrollmentrequest

import (
	"fmt"
	"math"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/otpki/otpki-pkg/helpers"
	certPB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func ModelToProto(model *sqlDB.EnrollmentRequest) (*enrollPB.EnrollmentRequestRecord, error) {
	if model.Status < math.MinInt32 || model.Status > math.MaxInt32 {
		return nil, fmt.Errorf("enrollment request status %d exceeds protobuf enum range", model.Status)
	}
	if model.Protocol < math.MinInt32 || model.Protocol > math.MaxInt32 {
		return nil, fmt.Errorf("enrollment request protocol %d exceeds protobuf enum range", model.Protocol)
	}
	record := &enrollPB.EnrollmentRequestRecord{
		Id:            model.ID.String(),
		CertificateId: helpers.NullUUIDToString(model.CertificateID),
		WorkItemId:    helpers.NullUUIDToString(model.WorkItemID),
		EndEntityId:   model.EndEntityID.String(),
		Status:        enrollPB.EnrollmentRequestStatus(model.Status),
		Request: &caPB.CertificateAuthorityArtifact{
			Format: model.RequestFormat,
			Data:   model.RequestData,
		},
		Protocol:  certPB.IssuingProtocol(model.Protocol),
		CreatedAt: timestamppb.New(model.CreatedAt.Time),
		UpdatedAt: timestamppb.New(model.UpdatedAt.Time),
	}
	return record, nil
}

func ProtoToModel(record *enrollPB.EnrollmentRequestRecord) *sqlDB.EnrollmentRequest {
	if record == nil {
		return nil
	}
	model := &sqlDB.EnrollmentRequest{
		ID:            record.GetIdUUID(),
		EndEntityID:   record.GetEndEntityIdUUID(),
		Status:        int64(record.GetStatus()),
		CertificateID: record.GetCertificateIdUUID(),
		WorkItemID:    record.GetWorkItemIdUUID(),
		RequestFormat: record.GetRequest().GetFormat(),
		RequestData:   record.GetRequest().GetData(),
		Protocol:      int64(record.GetProtocol()),
	}
	if createdAt := record.GetCreatedAt(); createdAt != nil {
		model.CreatedAt = pgtype.Timestamptz{Time: createdAt.AsTime(), Valid: true}
	}
	if updatedAt := record.GetUpdatedAt(); updatedAt != nil {
		model.UpdatedAt = pgtype.Timestamptz{Time: updatedAt.AsTime(), Valid: true}
	}
	return model
}
