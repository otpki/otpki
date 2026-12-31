package enrollmentrequest

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
)

// Store persists deferred enrollment requests so users can come back and check
// the status of a particular request.
type Store interface {
	// CreateEnrollmentRequest persists a new deferred enrollment request.
	CreateEnrollmentRequest(ctx context.Context, record *enrollPB.EnrollmentRequestRecord) (uuid.UUID, error)

	// GetEnrollmentRequest returns a single request record by ID.
	GetEnrollmentRequest(ctx context.Context, id uuid.UUID) (*enrollPB.EnrollmentRequestRecord, error)

	// GetEnrollmentRequestForUpdate returns a single request record by ID,
	// locking the row for the duration of the transaction.
	GetEnrollmentRequestForUpdate(ctx context.Context, id uuid.UUID) (*enrollPB.EnrollmentRequestRecord, error)

	// UpdateEnrollmentRequest updates an existing request record.
	UpdateEnrollmentRequest(ctx context.Context, record *enrollPB.EnrollmentRequestRecord) error

	// GetEnrollmentRequestsByEndEntityID lists all requests for an end entity.
	GetEnrollmentRequestsByEndEntityID(ctx context.Context, endEntityID uuid.UUID) ([]*enrollPB.EnrollmentRequestRecord, error)

	// GetEnrollmentRequestByWorkItemID returns the request record linked to an
	// approval work item, if the deferral created one.
	GetEnrollmentRequestByWorkItemID(ctx context.Context, workItemID uuid.UUID) (*enrollPB.EnrollmentRequestRecord, error)

	// ImportEnrollmentRequests imports a page of enrollment request records.
	ImportEnrollmentRequests(ctx context.Context, page []*enrollPB.EnrollmentRequestRecord, dryRun bool) (int64, error)

	// ExportEnrollmentRequests exports enrollment request records with pagination.
	ExportEnrollmentRequests(ctx context.Context, query *queryPB.PaginationRequest) ([]*enrollPB.EnrollmentRequestRecord, *queryPB.PaginationResponse, error)
}
