package enroller

import (
	"context"

	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	"google.golang.org/protobuf/proto"
)

// EnrollAndPickup performs a two-phase enrollment when the request contains an
// inline end entity (Add/Edit) and a CSR. It first submits the Add/Edit without
// the CSR, then submits the CSR as a pick-up against the resulting end entity.
//
// If the Add/Edit is approval-gated, the returned response will have an
// end entity with status WAITING_FOR_APPROVAL and no certificate. The caller
// (typically a protocol adapter that supports polling) is responsible for
// retrying pick-up later using the end entity ID or login.
func EnrollAndPickup(ctx context.Context, svc Service, req *EnrollRequest) (*enrollPB.EnrollmentResponse, error) {
	if req == nil || req.Enrollment == nil {
		return nil, ErrEnrollmentInvalidData.New(ctx, "enrollment request is required")
	}

	// Only split when the caller is trying to create an EE and provide a CSR
	// in the same call. An end entity accompanying an existing-entity selector
	// is an update overlay, not a create, so it must not be split.
	if req.EndEntity == nil || req.Enrollment.Request == nil ||
		req.Enrollment.EndEntityId != nil || req.LoginID != "" {
		return svc.Enroll(ctx, req)
	}

	// Preserve the CSR and protocol from the original request.
	csr := proto.CloneOf(req.Enrollment.Request)
	protocol := req.Protocol

	// Phase 1: Add/Edit the end entity. The CSR stays on the enrollment so an
	// approval-gated request keeps the artifact in its pending data; on
	// approval the handler creates a request record the caller can claim by
	// request ID. When no approval is required the CSR issues immediately,
	// making phase 2 unnecessary.
	addEnrollment := proto.CloneOf(req.Enrollment)
	addReq := &EnrollRequest{
		Enrollment:                  addEnrollment,
		EndEntity:                   req.EndEntity,
		LoginID:                     req.LoginID,
		Password:                    req.Password,
		Protocol:                    protocol,
		ValidatePassword:            req.ValidatePassword,
		AutoResetGeneratedEndEntity: req.AutoResetGeneratedEndEntity,
		IssuedPrivateKey:            req.IssuedPrivateKey,
	}
	addResp, err := svc.Enroll(ctx, addReq)
	if err != nil {
		return nil, err
	}
	if addResp == nil || addResp.EndEntity == nil || addResp.EndEntity.Id == "" {
		return nil, ErrEnrollmentInvalidData.New(ctx, "add/edit end entity did not return a target end entity")
	}

	// If the Add/Edit is waiting for approval or the CA is inactive, the
	// caller must retry later. Return the Add/Edit response so the protocol
	// knows the target end entity ID.
	if addResp.EndEntity.Status != eePB.EndEntityStatus_END_ENTITY_STATUS_NEW {
		return addResp, nil
	}

	// Phase 2: pick up the certificate using the newly created end entity. A
	// deferred request record already carries the CSR, so claim it by request
	// ID instead of re-enrolling and creating a second record.
	if requestID := addResp.GetRequestId(); requestID != "" {
		return svc.Enroll(ctx, &EnrollRequest{
			Enrollment: &enrollPB.EnrollmentRequest{RequestId: &requestID},
			Protocol:   protocol,
		})
	}
	pickupReq := &EnrollRequest{
		Enrollment: &enrollPB.EnrollmentRequest{
			EndEntityId: new(addResp.EndEntity.Id),
			Request:     csr,
		},
		Protocol:                    protocol,
		ValidatePassword:            req.ValidatePassword,
		AutoResetGeneratedEndEntity: req.AutoResetGeneratedEndEntity,
		Password:                    req.Password,
		IssuedPrivateKey:            req.IssuedPrivateKey,
	}
	return svc.Enroll(ctx, pickupReq)
}
