package api

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	endEntityPB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1"
	endEntityPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1/end_entityv1connect"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/internal/services/issuance/endentity"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// ServiceHandlerLimited exposes the end entity routes that also run on a
// remote enrollment service, where every dependency is an RPC client. It
// covers reads plus the create/update/revoke mutations an enrollment-facing
// administrator needs; destructive and key-recovery operations stay on the
// issuance service's full handler.
type ServiceHandlerLimited struct {
	endEntityPBConnect.UnimplementedEndEntityServiceHandler
	eeStore        endentity.Store
	eeService      endentity.Service
	workItemStore  workitem.Store
	eeProfileStore endentityprofile.Store
	certProfStore  certificateprofile.Store
	caStore        certificateauthority.Store
	certificates   certificate.Store
}

func NewServiceHandlerLimited(eeStore endentity.Store, eeService endentity.Service, workItemStore workitem.Store, eeProfileStore endentityprofile.Store, certProfStore certificateprofile.Store, caStore certificateauthority.Store, certificates certificate.Store) *ServiceHandlerLimited {
	return &ServiceHandlerLimited{
		eeStore:        eeStore,
		eeService:      eeService,
		workItemStore:  workItemStore,
		eeProfileStore: eeProfileStore,
		certProfStore:  certProfStore,
		caStore:        caStore,
		certificates:   certificates,
	}
}

func (s *ServiceHandlerLimited) GetEndEntity(ctx context.Context, req *endEntityPB.GetEndEntityRequest) (*endEntityPB.GetEndEntityResponse, error) {
	value, err := s.eeStore.GetEndEntity(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	value.Password = ""
	value.PasswordClear = ""
	return &endEntityPB.GetEndEntityResponse{EndEntity: value}, nil
}

func (s *ServiceHandlerLimited) GetEndEntityCertificates(ctx context.Context, req *endEntityPB.GetEndEntityCertificatesRequest) (*endEntityPB.GetEndEntityCertificatesResponse, error) {
	certificates, err := s.certificates.GetCertificatesByEndEntityID(ctx, req.GetEndEntityIdUUID())
	if err != nil {
		return nil, err
	}
	return &endEntityPB.GetEndEntityCertificatesResponse{Certificates: certificates}, nil
}

func (s *ServiceHandlerLimited) GetEndEntityList(ctx context.Context, req *endEntityPB.GetEndEntityListRequest) (*endEntityPB.GetEndEntityListResponse, error) {
	data, meta, err := s.eeStore.GetEndEntityList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	for _, ee := range data {
		ee.Password = ""
		ee.PasswordClear = ""
	}
	return &endEntityPB.GetEndEntityListResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}

// getApprovalProfileIDForMutation resolves the add/edit approval profile for an
// end entity mutation. The certificate profile wins when both it and the CA
// configure one; a profile configured on either is enforced.
func (s *ServiceHandlerLimited) getApprovalProfileIDForMutation(ctx context.Context, value *eePB.EndEntity, updateMask *fieldmaskpb.FieldMask) (uuid.NullUUID, error) {
	certificateProfileID := value.GetCertificateProfileIdUUID()
	certificateAuthorityID := value.GetCertificateAuthorityIdUUID()

	if (certificateProfileID == uuid.Nil || certificateAuthorityID == uuid.Nil) && value.GetEndEntityProfileIdUUID() != uuid.Nil {
		profile, err := s.eeProfileStore.GetEndEntityProfile(ctx, value.GetEndEntityProfileIdUUID())
		if err != nil {
			return uuid.NullUUID{}, err
		}
		if certificateProfileID == uuid.Nil {
			certificateProfileID = profile.GetDefaultCertificateProfileIdUUID().UUID
		}
		if certificateAuthorityID == uuid.Nil {
			certificateAuthorityID = profile.GetDefaultCertificateAuthorityIdUUID().UUID
		}
	}

	var current *eePB.EndEntity
	needsCurrent := (certificateProfileID == uuid.Nil && (updateMask == nil || !slices.Contains(updateMask.Paths, "certificate_profile_id"))) ||
		(certificateAuthorityID == uuid.Nil && (updateMask == nil || !slices.Contains(updateMask.Paths, "certificate_authority_id")))
	if needsCurrent && value.GetIdUUID() != uuid.Nil {
		var err error
		current, err = s.eeStore.GetEndEntity(ctx, value.GetIdUUID())
		if err != nil {
			return uuid.NullUUID{}, err
		}
	}
	if current != nil {
		if certificateProfileID == uuid.Nil && (updateMask == nil || !slices.Contains(updateMask.Paths, "certificate_profile_id")) {
			certificateProfileID = current.GetCertificateProfileIdUUID()
		}
		if certificateAuthorityID == uuid.Nil && (updateMask == nil || !slices.Contains(updateMask.Paths, "certificate_authority_id")) {
			certificateAuthorityID = current.GetCertificateAuthorityIdUUID()
		}
	}

	if certificateProfileID != uuid.Nil {
		profile, err := s.certProfStore.GetCertificateProfile(ctx, certificateProfileID)
		if err != nil {
			return uuid.NullUUID{}, err
		}
		if id := profile.GetAddEditEndEntityApprovalProfileIdUUID(); id.Valid {
			return id, nil
		}
	}
	if certificateAuthorityID == uuid.Nil {
		return uuid.NullUUID{}, nil
	}
	ca, err := s.caStore.GetCertificateAuthority(ctx, certificateAuthorityID)
	if err != nil {
		return uuid.NullUUID{}, err
	}
	return ca.GetAddEditEndEntityApprovalProfileIdUUID(), nil
}

func (s *ServiceHandlerLimited) createEndEntityWorkItem(ctx context.Context, approvalProfileID, endEntityID uuid.UUID, loginID string, pendingData *anypb.Any) (uuid.UUID, error) {
	return s.workItemStore.CreateWorkItem(ctx, &authPB.WorkItem{
		ApprovalProfileId: approvalProfileID.String(),
		ResourceType:      authPB.Resource_RESOURCE_END_ENTITY,
		ResourceId:        endEntityID.String(),
		PendingData:       pendingData,
		Description:       fmt.Sprintf("End entity approval for %s", loginID),
	})
}

var forbiddenEndEntityUpdateMaskPaths = []string{
	"created_at",
	"updated_at",
	"password_clear",
	"remaining_requests",
}

func validateForbiddenEndEntityUpdateMaskPaths(ctx context.Context, updateMask *fieldmaskpb.FieldMask) error {
	if updateMask == nil {
		return nil
	}
	var forbidden []string
	for _, path := range forbiddenEndEntityUpdateMaskPaths {
		if slices.Contains(updateMask.Paths, path) {
			forbidden = append(forbidden, path)
		}
	}
	if len(forbidden) == 0 {
		return nil
	}
	return endentity.ErrEndEntityInvalidData.Errorf(ctx, "read-only end entity fields cannot be updated: %s", strings.Join(forbidden, ", "))
}

// validateKeyRecoveryStatusTransition rejects KEY_RECOVERY transitions made
// through the generic create/update paths. Entering or leaving that status
// must go through the mark/unmark RPCs so the configured key-recovery
// approval profile is honored.
func validateKeyRecoveryStatusTransition(ctx context.Context, status eePB.EndEntityStatus) error {
	if status == eePB.EndEntityStatus_END_ENTITY_STATUS_KEY_RECOVERY {
		return endentity.ErrEndEntityInvalidData.New(ctx, "key recovery status changes require the mark/unmark key recovery RPCs")
	}
	return nil
}

func (s *ServiceHandlerLimited) CreateEndEntity(ctx context.Context, req *endEntityPB.CreateEndEntityRequest) (*endEntityPB.CreateEndEntityResponse, error) {
	if err := validateKeyRecoveryStatusTransition(ctx, req.EndEntity.GetStatus()); err != nil {
		return nil, err
	}
	approvalProfileID, err := s.getApprovalProfileIDForMutation(ctx, req.EndEntity, nil)
	if err != nil {
		return nil, err
	}
	if approvalProfileID.Valid {
		endEntityID := req.EndEntity.GetIdUUID()
		if endEntityID == uuid.Nil {
			endEntityID = uuid.Must(uuid.NewV7())
			req.EndEntity.Id = endEntityID.String()
		}
		pendingData, err := workitem.NewPendingData(ctx, req)
		if err != nil {
			return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "packing pending end entity creation")
		}
		workItemID, err := s.createEndEntityWorkItem(ctx, approvalProfileID.UUID, endEntityID, req.EndEntity.LoginId, pendingData)
		if err != nil {
			return nil, err
		}
		return &endEntityPB.CreateEndEntityResponse{Id: endEntityID.String(), WorkItemId: new(workItemID.String())}, nil
	}

	id, err := s.eeStore.CreateEndEntity(ctx, req.EndEntity)
	if err != nil {
		return nil, err
	}
	return &endEntityPB.CreateEndEntityResponse{Id: id.String()}, nil
}

func (s *ServiceHandlerLimited) UpdateEndEntity(ctx context.Context, req *endEntityPB.UpdateEndEntityRequest) (*endEntityPB.UpdateEndEntityResponse, error) {
	if err := validateForbiddenEndEntityUpdateMaskPaths(ctx, req.UpdateMask); err != nil {
		return nil, err
	}
	statusTouched := req.UpdateMask == nil || slices.Contains(req.UpdateMask.Paths, "status")
	if statusTouched {
		if err := validateKeyRecoveryStatusTransition(ctx, req.EndEntity.GetStatus()); err != nil {
			return nil, err
		}
		current, err := s.eeStore.GetEndEntity(ctx, req.EndEntity.GetIdUUID())
		if err != nil {
			return nil, err
		}
		if current.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_KEY_RECOVERY {
			return nil, endentity.ErrEndEntityInvalidData.New(ctx, "key recovery status changes require the mark/unmark key recovery RPCs")
		}
	}
	approvalProfileID, err := s.getApprovalProfileIDForMutation(ctx, req.EndEntity, req.UpdateMask)
	if err != nil {
		return nil, err
	}
	if approvalProfileID.Valid {
		current, err := s.eeStore.GetEndEntity(ctx, req.EndEntity.GetIdUUID())
		if err != nil {
			return nil, err
		}
		loginID := req.EndEntity.LoginId
		if loginID == "" {
			loginID = current.LoginId
		}
		// Stamp the current updated_at into the pending request so the approval
		// handler can detect if the EE was modified by another request while this
		// one was pending.
		req.EndEntity.UpdatedAt = current.UpdatedAt
		pendingData, err := workitem.NewPendingData(ctx, req)
		if err != nil {
			return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "packing pending end entity update")
		}
		workItemID, err := s.createEndEntityWorkItem(ctx, approvalProfileID.UUID, req.EndEntity.GetIdUUID(), loginID, pendingData)
		if err != nil {
			return nil, err
		}
		return &endEntityPB.UpdateEndEntityResponse{WorkItemId: new(workItemID.String())}, nil
	}

	if err := s.eeStore.UpdateEndEntity(ctx, req.EndEntity, req.UpdateMask); err != nil {
		return nil, err
	}
	return &endEntityPB.UpdateEndEntityResponse{}, nil
}

func (s *ServiceHandlerLimited) RevokeEndEntity(ctx context.Context, req *endEntityPB.RevokeEndEntityRequest) (*endEntityPB.RevokeEndEntityResponse, error) {
	workItemID, err := s.eeService.RevokeEndEntity(ctx, req.GetEndEntityIdUUID(), req.RevocationReasonCode)
	if err != nil {
		return nil, err
	}
	resp := &endEntityPB.RevokeEndEntityResponse{}
	if workItemID.Valid {
		resp.WorkItemId = new(workItemID.UUID.String())
	}
	return resp, nil
}
