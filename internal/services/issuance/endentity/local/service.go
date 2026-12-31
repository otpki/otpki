package local

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	endEntityPB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/internal/services/issuance/endentity"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type Service struct {
	db             database.Querier
	endEntityStore endentity.Store
	certificates   certificate.Store
	profiles       certificateprofile.Store
	cas            certificateauthority.Store
	wi             workitem.Store
}

const eeRevocationPayloadKind = "otpki.end_entity.revocation.v1"

type eeRevocationPayload struct {
	Kind             string     `json:"kind"`
	RevocationReason string     `json:"revocation_reason"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
}

func NewService(db database.Querier, endEntityStore endentity.Store, certificates certificate.Store, profiles certificateprofile.Store, cas certificateauthority.Store, wi workitem.Store) *Service {
	return &Service{db: db, endEntityStore: endEntityStore, certificates: certificates, profiles: profiles, cas: cas, wi: wi}
}

func (s *Service) WorkItemHandler() workitem.Handler {
	return &endEntityWorkItemHandler{svc: s}
}

type endEntityWorkItemHandler struct {
	svc *Service
}

// isStaleEndEntity returns true when the current end entity was modified after
// the work item was created, or when it is already in a terminal state that the
// mutation should not overwrite. It is used to make post-approval handlers
// idempotent and safe for out-of-order approval.
func isStaleEndEntity(current *eePB.EndEntity, workItem *authPB.WorkItem, terminal bool) bool {
	if current == nil {
		return false
	}
	if terminal && current.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_REVOKED {
		return true
	}
	if current.UpdatedAt != nil && workItem.GetCreatedAt() != nil {
		if current.UpdatedAt.AsTime().After(workItem.GetCreatedAt().AsTime()) {
			return true
		}
	}
	return false
}

func endEntityIDFromWorkItem(ctx context.Context, workItem *authPB.WorkItem) (uuid.UUID, error) {
	if workItem == nil {
		return uuid.Nil, oopsie.In(endentity.ServiceName).New(ctx, "work item is nil")
	}
	id := workItem.GetResourceIdUUID()
	if id == uuid.Nil {
		return uuid.Nil, oopsie.In(endentity.ServiceName).Errorf(ctx, "work item %s does not identify a target end entity", workItem.Id)
	}
	return id, nil
}

func (h *endEntityWorkItemHandler) OnWorkItemApproved(ctx context.Context, workItem *authPB.WorkItem) error {
	id, err := endEntityIDFromWorkItem(ctx, workItem)
	if err != nil {
		return err
	}
	if workitem.PendingDataIs(workItem.PendingData, &endEntityPB.CreateEndEntityRequest{}) {
		var request endEntityPB.CreateEndEntityRequest
		if err := workitem.UnmarshalPendingData(ctx, workItem.PendingData, &request); err != nil {
			return oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "decoding pending end entity creation for work item %s", workItem.Id)
		}
		if request.EndEntity.Id == "" {
			request.EndEntity.Id = id.String()
		}
		_, err = h.svc.endEntityStore.CreateEndEntity(ctx, request.EndEntity)
		if err != nil && oopsie.ConnectCodeOf(err) == connect.CodeAlreadyExists {
			// The end entity already exists (replay or another work item won the race).
			return nil
		}
		return err
	}
	if workitem.PendingDataIs(workItem.PendingData, &endEntityPB.UpdateEndEntityRequest{}) {
		var request endEntityPB.UpdateEndEntityRequest
		if err := workitem.UnmarshalPendingData(ctx, workItem.PendingData, &request); err != nil {
			return oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "decoding pending end entity update for work item %s", workItem.Id)
		}
		current, err := h.svc.endEntityStore.GetEndEntity(ctx, id)
		if err == nil && isStaleEndEntity(current, workItem, true) {
			// A newer state exists or the entity has been revoked; do not apply an old update.
			return nil
		}
		if err == nil && current == nil {
			return nil
		}
		if err != nil && oopsie.ConnectCodeOf(err) != connect.CodeNotFound {
			return err
		}
		if current == nil {
			// The EE did not exist at approval time (create approved out of order after an
			// earlier update was requested). Create it with the requested shape.
			ee := request.EndEntity
			if ee.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_UNSPECIFIED {
				ee.Status = eePB.EndEntityStatus_END_ENTITY_STATUS_NEW
			}
			if ee.Id == "" {
				ee.Id = id.String()
			}
			_, err = h.svc.endEntityStore.CreateEndEntity(ctx, ee)
			return err
		}
		if len(request.GetUpdateMask().GetPaths()) == 0 {
			return nil
		}
		// Use the updated_at that was recorded when the work item was created as the
		// expected version. If for some reason it was not recorded, fall back to the
		// current updated_at, which disables the guard but still allows the update.
		if request.EndEntity.UpdatedAt == nil {
			request.EndEntity.UpdatedAt = current.UpdatedAt
		}
		if err := h.svc.endEntityStore.UpdateEndEntity(ctx, request.EndEntity, request.UpdateMask); err != nil {
			if oopsie.ConnectCodeOf(err) == connect.CodeAborted {
				// Another request updated the EE in the meantime; this approval is stale.
				return nil
			}
			return err
		}
		return nil
	}
	if workitem.PendingDataIs(workItem.PendingData, &endEntityPB.MarkEndEntityForKeyRecoveryRequest{}) {
		var request endEntityPB.MarkEndEntityForKeyRecoveryRequest
		if err := workitem.UnmarshalPendingData(ctx, workItem.PendingData, &request); err != nil {
			return oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "decoding pending key recovery mark for work item %s", workItem.Id)
		}
		current, err := h.svc.endEntityStore.GetEndEntity(ctx, id)
		if err != nil {
			if oopsie.ConnectCodeOf(err) == connect.CodeNotFound {
				return nil
			}
			return err
		}
		if current.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_REVOKED || current.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_KEY_RECOVERY || isStaleEndEntity(current, workItem, false) {
			return nil
		}
		_, err = h.svc.setKeyRecoveryStatus(ctx, id, true)
		return err
	}
	if workitem.PendingDataIs(workItem.PendingData, &endEntityPB.UnmarkEndEntityForKeyRecoveryRequest{}) {
		var request endEntityPB.UnmarkEndEntityForKeyRecoveryRequest
		if err := workitem.UnmarshalPendingData(ctx, workItem.PendingData, &request); err != nil {
			return oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "decoding pending key recovery unmark for work item %s", workItem.Id)
		}
		current, err := h.svc.endEntityStore.GetEndEntity(ctx, id)
		if err != nil {
			if oopsie.ConnectCodeOf(err) == connect.CodeNotFound {
				return nil
			}
			return err
		}
		if current.Status != eePB.EndEntityStatus_END_ENTITY_STATUS_KEY_RECOVERY || isStaleEndEntity(current, workItem, false) {
			return nil
		}
		_, err = h.svc.setKeyRecoveryStatus(ctx, id, false)
		return err
	}
	if workitem.PendingDataIs(workItem.PendingData, &wrapperspb.BytesValue{}) {
		value := &wrapperspb.BytesValue{}
		if err := workitem.UnmarshalPendingData(ctx, workItem.PendingData, value); err != nil {
			return err
		}
		payload, handled, err := unmarshalEERevocationPayload(value.Value)
		if err != nil || !handled {
			return err
		}
		current, err := h.svc.endEntityStore.GetEndEntity(ctx, id)
		if err == nil && current != nil {
			if current.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_REVOKED || isStaleEndEntity(current, workItem, true) {
				return nil
			}
		}
		if oopsie.ConnectCodeOf(err) != connect.CodeNotFound && err != nil {
			return err
		}
		if current == nil {
			// Nothing to revoke.
			return nil
		}
		_, err = h.svc.doRevokeEndEntity(ctx, id, payload.RevocationReason, payload.RevokedAt)
		return err
	}
	// Unknown pending data shape; this work item is owned by another handler
	// (e.g. the enroller's Add/Edit approval payload).
	return nil
}

func (h *endEntityWorkItemHandler) OnWorkItemRejected(context.Context, *authPB.WorkItem) error {
	return nil
}

func (s *Service) RevokeEndEntity(ctx context.Context, endEntityID uuid.UUID, revocationReason string) (uuid.NullUUID, error) {
	if revocationReason == "" {
		return uuid.NullUUID{}, endentity.ErrEndEntityInvalidData.New(ctx, "revocation reason is required")
	}

	ee, err := s.endEntityStore.GetEndEntity(ctx, endEntityID)
	if err != nil {
		return uuid.NullUUID{}, err
	}
	if ee.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_REVOKED {
		return uuid.NullUUID{}, nil
	}

	approvalProfileID, err := s.revocationApprovalProfileID(ctx, ee)
	if err != nil {
		return uuid.NullUUID{}, err
	}
	if approvalProfileID.Valid {
		workItemID, err := s.queueRevocationWorkItem(ctx, approvalProfileID.UUID, endEntityID, revocationReason, nil)
		if err != nil {
			return uuid.NullUUID{}, err
		}
		return uuid.NullUUID{UUID: workItemID, Valid: true}, nil
	}

	return s.doRevokeEndEntity(ctx, endEntityID, revocationReason, nil)
}

func (s *Service) doRevokeEndEntity(ctx context.Context, endEntityID uuid.UUID, revocationReason string, _ *time.Time) (uuid.NullUUID, error) {
	if err := s.endEntityStore.UpdateEndEntityStatus(ctx, endEntityID, eePB.EndEntityStatus_END_ENTITY_STATUS_REVOKED); err != nil {
		return uuid.NullUUID{}, err
	}
	certificates, err := s.certificates.GetCertificatesByEndEntityID(ctx, endEntityID)
	if err != nil {
		return uuid.NullUUID{}, err
	}
	certificateIDs := make([]uuid.UUID, len(certificates))
	for index, certificate := range certificates {
		certificateIDs[index] = certificate.GetIdUUID()
	}
	if _, err := s.certificates.RevokeCertificates(certificate.WithParentRevocation(ctx), certificateIDs, revocationReason); err != nil {
		return uuid.NullUUID{}, err
	}
	return uuid.NullUUID{}, nil
}

func (s *Service) keyRecoveryApprovalProfileID(ctx context.Context, ee *eePB.EndEntity) (uuid.NullUUID, error) {
	profileID := ee.GetCertificateProfileIdUUID()
	if profileID != uuid.Nil {
		profile, err := s.profiles.GetCertificateProfile(ctx, profileID)
		if err != nil {
			return uuid.NullUUID{}, err
		}
		if id := profile.GetKeyRecoveryApprovalProfileIdUUID(); id.Valid {
			return id, nil
		}
	}

	caID := ee.GetCertificateAuthorityIdUUID()
	if caID == uuid.Nil {
		return uuid.NullUUID{}, nil
	}
	ca, err := s.cas.GetCertificateAuthority(ctx, caID)
	if err != nil {
		return uuid.NullUUID{}, err
	}
	return ca.GetKeyRecoveryApprovalProfileIdUUID(), nil
}

// setKeyRecoveryStatus applies or clears the key recovery mark after any
// configured approval has passed.
func (s *Service) setKeyRecoveryStatus(ctx context.Context, endEntityID uuid.UUID, marked bool) (uuid.NullUUID, error) {
	status := eePB.EndEntityStatus_END_ENTITY_STATUS_NEW
	if marked {
		status = eePB.EndEntityStatus_END_ENTITY_STATUS_KEY_RECOVERY
	}
	if err := s.endEntityStore.UpdateEndEntityStatus(ctx, endEntityID, status); err != nil {
		return uuid.NullUUID{}, err
	}
	return uuid.NullUUID{}, nil
}

func (s *Service) setKeyRecoveryStatusWithApproval(ctx context.Context, endEntityID uuid.UUID, marked bool) (uuid.NullUUID, error) {
	ee, err := s.endEntityStore.GetEndEntity(ctx, endEntityID)
	if err != nil {
		return uuid.NullUUID{}, err
	}
	if ee.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_REVOKED {
		return uuid.NullUUID{}, endentity.ErrEndEntityInvalidData.New(ctx, "revoked end entity cannot be marked for key recovery")
	}
	if marked && !ee.GetKeyRecoverable() {
		return uuid.NullUUID{}, endentity.ErrEndEntityInvalidData.New(ctx, "end entity is not key recoverable")
	}
	target := eePB.EndEntityStatus_END_ENTITY_STATUS_KEY_RECOVERY
	if !marked {
		target = eePB.EndEntityStatus_END_ENTITY_STATUS_NEW
	}
	if ee.Status == target {
		return uuid.NullUUID{}, nil
	}
	approvalProfileID, err := s.keyRecoveryApprovalProfileID(ctx, ee)
	if err != nil {
		return uuid.NullUUID{}, err
	}
	if approvalProfileID.Valid {
		var pending proto.Message
		if marked {
			pending = &endEntityPB.MarkEndEntityForKeyRecoveryRequest{EndEntityId: endEntityID.String()}
		} else {
			pending = &endEntityPB.UnmarkEndEntityForKeyRecoveryRequest{EndEntityId: endEntityID.String()}
		}
		pendingData, err := workitem.NewPendingData(ctx, pending)
		if err != nil {
			return uuid.NullUUID{}, err
		}
		verb := "mark"
		if !marked {
			verb = "unmark"
		}
		workItemID, err := s.wi.CreateWorkItem(ctx, &authPB.WorkItem{
			ApprovalProfileId: approvalProfileID.UUID.String(),
			ResourceType:      authPB.Resource_RESOURCE_END_ENTITY,
			ResourceId:        endEntityID.String(),
			PendingData:       pendingData,
			Description:       fmt.Sprintf("%s end entity %s for key recovery", verb, endEntityID),
		})
		if err != nil {
			return uuid.NullUUID{}, err
		}
		return uuid.NullUUID{UUID: workItemID, Valid: true}, nil
	}
	return s.setKeyRecoveryStatus(ctx, endEntityID, marked)
}

func (s *Service) MarkEndEntityForKeyRecovery(ctx context.Context, endEntityID uuid.UUID) (uuid.NullUUID, error) {
	return s.setKeyRecoveryStatusWithApproval(ctx, endEntityID, true)
}

func (s *Service) UnmarkEndEntityForKeyRecovery(ctx context.Context, endEntityID uuid.UUID) (uuid.NullUUID, error) {
	return s.setKeyRecoveryStatusWithApproval(ctx, endEntityID, false)
}

func (s *Service) revocationApprovalProfileID(ctx context.Context, ee *eePB.EndEntity) (uuid.NullUUID, error) {
	profileID := ee.GetCertificateProfileIdUUID()
	if profileID != uuid.Nil {
		profile, err := s.profiles.GetCertificateProfile(ctx, profileID)
		if err != nil {
			return uuid.NullUUID{}, err
		}
		if id := profile.GetRevocationApprovalProfileIdUUID(); id.Valid {
			return id, nil
		}
	}

	caID := ee.GetCertificateAuthorityIdUUID()
	if caID == uuid.Nil {
		return uuid.NullUUID{}, nil
	}
	ca, err := s.cas.GetCertificateAuthority(ctx, caID)
	if err != nil {
		return uuid.NullUUID{}, err
	}
	return ca.GetRevocationApprovalProfileIdUUID(), nil
}

func (s *Service) queueRevocationWorkItem(ctx context.Context, approvalProfileID, endEntityID uuid.UUID, reason string, revokedAt *time.Time) (uuid.UUID, error) {
	payload := &eeRevocationPayload{Kind: eeRevocationPayloadKind, RevocationReason: reason}
	if revokedAt != nil {
		payload.RevokedAt = revokedAt
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return uuid.Nil, err
	}
	pendingData, err := workitem.NewPendingData(ctx, wrapperspb.Bytes(data))
	if err != nil {
		return uuid.Nil, err
	}
	return s.wi.CreateWorkItem(ctx, &authPB.WorkItem{
		ApprovalProfileId: approvalProfileID.String(),
		ResourceType:      authPB.Resource_RESOURCE_END_ENTITY,
		ResourceId:        endEntityID.String(),
		PendingData:       pendingData,
		Description:       fmt.Sprintf("End entity revocation for %s", endEntityID),
	})
}

func unmarshalEERevocationPayload(data []byte) (*eeRevocationPayload, bool, error) {
	var payload eeRevocationPayload
	handled, err := workitem.UnmarshalApprovalPayload(data, eeRevocationPayloadKind, &payload)
	if err != nil || !handled {
		return nil, handled, err
	}
	return &payload, true, nil
}
