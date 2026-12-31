package local

import (
	"context"
	"errors"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/enrollment/enrollmentrequest"
	"github.com/otpki/pgprotopaginate/paginate"
)

type Store struct {
	db database.Querier
}

func NewStore(db database.Querier) *Store {
	return &Store{db: db}
}

func (s *Store) CreateEnrollmentRequest(ctx context.Context, record *enrollPB.EnrollmentRequestRecord) (uuid.UUID, error) {
	if record == nil {
		return uuid.Nil, enrollmentrequest.ErrEnrollmentRequestInvalidData.New(ctx, "enrollment request record is nil")
	}
	if record.GetId() == "" {
		record.Id = uuid.Must(uuid.NewV7()).String()
	}
	model := enrollmentrequest.ProtoToModel(record)
	if model == nil {
		return uuid.Nil, enrollmentrequest.ErrEnrollmentRequestInvalidData.New(ctx, "enrollment request record is nil")
	}
	id, err := s.db.InsertEnrollmentRequest(ctx, sqlDB.EnrollmentRequestToInsertParams(model))
	if err != nil {
		return uuid.Nil, enrollmentrequest.ErrEnrollmentRequestStore.Wrapf(ctx, err, "inserting enrollment request")
	}
	return id, nil
}

func (s *Store) GetEnrollmentRequest(ctx context.Context, id uuid.UUID) (*enrollPB.EnrollmentRequestRecord, error) {
	return s.getEnrollmentRequest(ctx, id, false)
}

func (s *Store) GetEnrollmentRequestForUpdate(ctx context.Context, id uuid.UUID) (*enrollPB.EnrollmentRequestRecord, error) {
	return s.getEnrollmentRequest(ctx, id, true)
}

func (s *Store) getEnrollmentRequest(ctx context.Context, id uuid.UUID, forUpdate bool) (*enrollPB.EnrollmentRequestRecord, error) {
	var model sqlDB.EnrollmentRequest
	var err error
	if forUpdate {
		model, err = s.db.SelectEnrollmentRequestForUpdate(ctx, id)
	} else {
		model, err = s.db.SelectEnrollmentRequest(ctx, id)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, enrollmentrequest.ErrEnrollmentRequestNotFound.Wrapf(ctx, err, "selecting enrollment request %s", id)
		}
		return nil, enrollmentrequest.ErrEnrollmentRequestStore.Wrapf(ctx, err, "selecting enrollment request %s", id)
	}
	return enrollmentrequest.ModelToProto(&model)
}

func (s *Store) UpdateEnrollmentRequest(ctx context.Context, record *enrollPB.EnrollmentRequestRecord) error {
	model := enrollmentrequest.ProtoToModel(record)
	if model == nil {
		return enrollmentrequest.ErrEnrollmentRequestInvalidData.New(ctx, "enrollment request record is nil")
	}
	if _, err := s.db.UpdateEnrollmentRequest(ctx, sqlDB.EnrollmentRequestToUpdateParams(model, nil)); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return enrollmentrequest.ErrEnrollmentRequestNotFound.Wrapf(ctx, err, "updating enrollment request %s", record.GetId())
		}
		return enrollmentrequest.ErrEnrollmentRequestStore.Wrapf(ctx, err, "updating enrollment request %s", record.GetId())
	}
	return nil
}

func (s *Store) GetEnrollmentRequestByWorkItemID(ctx context.Context, workItemID uuid.UUID) (*enrollPB.EnrollmentRequestRecord, error) {
	model, err := s.db.SelectEnrollmentRequestByWorkItemID(ctx, uuid.NullUUID{UUID: workItemID, Valid: true})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, enrollmentrequest.ErrEnrollmentRequestNotFound.Wrapf(ctx, err, "selecting enrollment request for work item %s", workItemID)
		}
		return nil, enrollmentrequest.ErrEnrollmentRequestStore.Wrapf(ctx, err, "selecting enrollment request for work item %s", workItemID)
	}
	return enrollmentrequest.ModelToProto(&model)
}

func (s *Store) GetEnrollmentRequestsByEndEntityID(ctx context.Context, endEntityID uuid.UUID) ([]*enrollPB.EnrollmentRequestRecord, error) {
	models, err := s.db.SelectEnrollmentRequestsByEndEntityID(ctx, endEntityID)
	if err != nil {
		return nil, enrollmentrequest.ErrEnrollmentRequestStore.Wrapf(ctx, err, "selecting enrollment requests for end entity %s", endEntityID)
	}
	records := make([]*enrollPB.EnrollmentRequestRecord, 0, len(models))
	for i := range models {
		record, err := enrollmentrequest.ModelToProto(&models[i])
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

func (s *Store) ImportEnrollmentRequests(ctx context.Context, page []*enrollPB.EnrollmentRequestRecord, dryRun bool) (int64, error) {
	if dryRun {
		return int64(len(page)), nil
	}
	var count int64
	for _, record := range page {
		model := enrollmentrequest.ProtoToModel(record)
		if model == nil {
			return count, enrollmentrequest.ErrEnrollmentRequestInvalidData.New(ctx, "enrollment request record is nil")
		}
		if _, err := s.db.InsertEnrollmentRequest(ctx, sqlDB.EnrollmentRequestToInsertParams(model)); err != nil {
			return count, enrollmentrequest.ErrEnrollmentRequestStore.Wrapf(ctx, err, "inserting enrollment request during import")
		}
		count++
	}
	return count, nil
}

func (s *Store) ExportEnrollmentRequests(ctx context.Context, query *queryPB.PaginationRequest) ([]*enrollPB.EnrollmentRequestRecord, *queryPB.PaginationResponse, error) {
	return paginate.ProtoPaginate(
		ctx,
		s.db.Conn(),
		nil,
		"enrollment_requests",
		query,
		enrollmentrequest.ModelToProto,
	)
}
