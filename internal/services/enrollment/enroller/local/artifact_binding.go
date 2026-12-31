package local

import (
	"context"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/oopsie"
	authpb "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	capb "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/internal/services/enrollment/enroller"
)

func checkArtifact(ctx context.Context, artifact *capb.CertificateAuthorityArtifact, expected *[32]byte) error {
	// no expected digest means the caller does not need to check the artifact
	if expected == nil {
		return nil
	}

	// hash the current artifact and compare it with the one from the original request
	// this prevents enrollment from continuing if the request was changed
	actual, err := enroller.ArtifactDigest(artifact)
	if err != nil || actual != *expected {
		return enroller.ErrEnrollmentInvalidState.New(ctx, "request artifact no longer matches original enrollment")
	}
	return nil
}

// checkBoundArtifact verifies the original request using the caller's snapshot.
// Status checks, approval reads and pickup must reuse this transaction so a
// concurrent approval edit cannot change the artifact between those reads.
func (s *Service) checkBoundArtifact(ctx context.Context, requestID string, expected *[32]byte) error {
	if expected == nil {
		return nil
	}
	if err := s.db.Conn().RequireSnapshot(ctx); err != nil {
		return enroller.ErrEnrollmentInvalidData.Wrap(ctx, err)
	}

	id, err := uuid.Parse(requestID)
	if err != nil {
		return enroller.ErrEnrollmentInvalidData.Wrap(ctx, err)
	}

	// first try treating the id as an existing enrollment request
	// all later reads will see this same request version
	record, err := s.ers.GetEnrollmentRequest(ctx, id)
	if err == nil {
		return checkArtifact(ctx, record.Request, expected)
	}
	if oopsie.ConnectCodeOf(err) != connect.CodeNotFound {
		return err
	}

	// if there is no enrollment request with this id it may instead be a work item
	// work items hold enrollment requests that are still waiting for approval

	// Read pending approval data from the same snapshot as the request lookup.
	row, err := s.db.SelectWorkItem(ctx, id)
	if err != nil {
		return err
	}
	item, err := workitem.ModelToProto(ctx, &row.WorkItem)
	if err != nil {
		return err
	}

	// only end entity work items can represent this kind of enrollment
	if item.ResourceType != authpb.Resource_RESOURCE_END_ENTITY {
		return enroller.ErrEnrollmentInvalidData.New(ctx, "request is not an enrollment")
	}

	// extract the enrollment request stored inside the pending approval
	pending, handled, err := pendingApprovalRequest(ctx, item)
	if err != nil {
		return err
	}

	// this flow only supports normal certificate enrollment
	// reject requests that changed into server key generation or key recovery
	if !handled || pending.Enrollment.GetServerKeyGeneration() != nil || pending.Enrollment.GetKeyRecovery() != nil {
		return enroller.ErrEnrollmentInvalidState.New(ctx, "request artifact mode no longer matches original enrollment")
	}

	// check that the pending request still matches the original artifact
	if err := checkArtifact(ctx, pending.Enrollment.GetRequest(), expected); err != nil {
		return err
	}

	// If approval already created a linked request in this snapshot, verify it
	// too. Approval completed later is deliberately picked up on the next poll.
	record, err = s.ers.GetEnrollmentRequestByWorkItemID(ctx, id)
	if oopsie.ConnectCodeOf(err) == connect.CodeNotFound {
		return nil
	}
	if err != nil {
		return err
	}

	return checkArtifact(ctx, record.Request, expected)
}
