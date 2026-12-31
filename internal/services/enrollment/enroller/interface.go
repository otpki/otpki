package enroller

import (
	"context"
	"crypto"

	"github.com/google/uuid"

	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type EnrollRequest struct {
	// ExpectedArtifactDigest is a local-only constraint for a deferred request
	// It requires a caller owned transaction, rpc rejects it
	ExpectedArtifactDigest      *[32]byte
	Enrollment                  *enrollPB.EnrollmentRequest
	EndEntity                   *eePB.EndEntity
	LoginID                     string
	Password                    string
	Protocol                    certificatePB.IssuingProtocol
	ValidatePassword            bool
	AutoResetGeneratedEndEntity bool
	RequestID                   string
	// WorkItemID identifies the approval work item this request applies.
	// Set only by the work item handler so a request record deferred during
	// the apply is linked to the work item at creation.
	WorkItemID uuid.UUID
	// IssuedPrivateKey is the private key that backs the requested
	// certificate when the caller generated the key server-side (e.g. EST
	// serverkeygen). It is archived for key recovery when the end entity is
	// key recoverable.
	IssuedPrivateKey crypto.Signer
	// EndEntityUpdateMask lists which EndEntity fields to apply when the
	// end entity accompanies an existing-entity enrollment as an update
	// overlay.
	EndEntityUpdateMask *fieldmaskpb.FieldMask
}

type Service interface {
	// Enroll is gated by the dedicated ENROLL permission. The implementation
	// performs the transitive end entity, profile, CA, certificate, and work
	// item operations under an internal permission grant merged into the
	// caller's principal, so callers need only ENROLL.
	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_ENROLL
	Enroll(ctx context.Context, req *EnrollRequest) (*enrollPB.EnrollmentResponse, error)
	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_ENROLL
	GetEnrollmentStatus(ctx context.Context, req *GetEnrollmentStatusRequest) (*enrollPB.EnrollmentResponse, error)
}

type GetEnrollmentStatusRequest struct {
	// ExpectedArtifactDigest has the same "local-only" contract as EnrollRequest.
	ExpectedArtifactDigest *[32]byte
	EndEntityID            string
	LoginID                string
	RequestID              string
	Password               string
}
