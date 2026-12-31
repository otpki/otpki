package api

import (
	"context"

	endEntityPB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/internal/services/issuance/endentity"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile"
)

// ServiceHandler is the full end entity API. It embeds the limited handler
// (which is also exposed on remote enrollment services) and adds the
// issuance-service-only operations: deletion and key-recovery management.
type ServiceHandler struct {
	*ServiceHandlerLimited
	eeService endentity.Service
}

func NewServiceHandler(eeStore endentity.Store, eeService endentity.Service, workItemStore workitem.Store, eeProfileStore endentityprofile.Store, certProfStore certificateprofile.Store, caStore certificateauthority.Store, certificates certificate.Store) *ServiceHandler {
	return &ServiceHandler{
		ServiceHandlerLimited: NewServiceHandlerLimited(eeStore, eeService, workItemStore, eeProfileStore, certProfStore, caStore, certificates),
		eeService:             eeService,
	}
}

func (s *ServiceHandler) DeleteEndEntity(ctx context.Context, req *endEntityPB.DeleteEndEntityRequest) (*endEntityPB.DeleteEndEntityResponse, error) {
	if err := s.eeStore.DeleteEndEntity(ctx, req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &endEntityPB.DeleteEndEntityResponse{}, nil
}

func (s *ServiceHandler) MarkEndEntityForKeyRecovery(ctx context.Context, req *endEntityPB.MarkEndEntityForKeyRecoveryRequest) (*endEntityPB.MarkEndEntityForKeyRecoveryResponse, error) {
	workItemID, err := s.eeService.MarkEndEntityForKeyRecovery(ctx, req.GetEndEntityIdUUID())
	if err != nil {
		return nil, err
	}
	resp := &endEntityPB.MarkEndEntityForKeyRecoveryResponse{}
	if workItemID.Valid {
		resp.WorkItemId = new(workItemID.UUID.String())
	}
	return resp, nil
}

func (s *ServiceHandler) UnmarkEndEntityForKeyRecovery(ctx context.Context, req *endEntityPB.UnmarkEndEntityForKeyRecoveryRequest) (*endEntityPB.UnmarkEndEntityForKeyRecoveryResponse, error) {
	workItemID, err := s.eeService.UnmarkEndEntityForKeyRecovery(ctx, req.GetEndEntityIdUUID())
	if err != nil {
		return nil, err
	}
	resp := &endEntityPB.UnmarkEndEntityForKeyRecoveryResponse{}
	if workItemID.Valid {
		resp.WorkItemId = new(workItemID.UUID.String())
	}
	return resp, nil
}

func (s *ServiceHandler) GetEndEntityKeyRecoveryDataList(ctx context.Context, req *endEntityPB.GetEndEntityKeyRecoveryDataListRequest) (*endEntityPB.GetEndEntityKeyRecoveryDataListResponse, error) {
	data, err := s.eeStore.GetEndEntityKeyRecoveryDataList(ctx, req.GetEndEntityIdUUID())
	if err != nil {
		return nil, err
	}
	return &endEntityPB.GetEndEntityKeyRecoveryDataListResponse{Data: data}, nil
}

func (s *ServiceHandler) DeleteEndEntityKeyRecoveryData(ctx context.Context, req *endEntityPB.DeleteEndEntityKeyRecoveryDataRequest) (*endEntityPB.DeleteEndEntityKeyRecoveryDataResponse, error) {
	if err := s.eeStore.DeleteEndEntityKeyRecoveryData(ctx, req.GetEndEntityIdUUID(), req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &endEntityPB.DeleteEndEntityKeyRecoveryDataResponse{}, nil
}
