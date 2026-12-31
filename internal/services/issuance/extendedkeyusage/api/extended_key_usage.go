package api

import (
	"context"

	extendedKeyUsagePB "github.com/otpki/otpki/gen/otpki/public/issuance/extended_key_usage/v1"
	extendedKeyUsagePBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/extended_key_usage/v1/extended_key_usagev1connect"
	"github.com/otpki/otpki/internal/services/issuance/extendedkeyusage"
)

type ServiceHandler struct {
	extendedKeyUsagePBConnect.UnimplementedExtendedKeyUsageServiceHandler
	extKeyStore extendedkeyusage.Store
}

func NewServiceHandler(extKeyStore extendedkeyusage.Store) *ServiceHandler {
	return &ServiceHandler{extKeyStore: extKeyStore}
}

// GetCustomExtKeyUsage retrieves a custom extended key usage by ID
func (s *ServiceHandler) GetCustomExtKeyUsage(ctx context.Context, req *extendedKeyUsagePB.GetCustomExtKeyUsageRequest) (*extendedKeyUsagePB.GetCustomExtKeyUsageResponse, error) {
	eku, err := s.extKeyStore.GetCustomExtendedKeyUsage(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}

	return &extendedKeyUsagePB.GetCustomExtKeyUsageResponse{
		KeyUsage: eku,
	}, nil
}

// GetCustomExtKeyUsageList retrieves a paginated list of custom extended key usages
func (s *ServiceHandler) GetCustomExtKeyUsageList(ctx context.Context, req *extendedKeyUsagePB.GetCustomExtKeyUsageListRequest) (*extendedKeyUsagePB.GetCustomExtKeyUsageListResponse, error) {
	data, meta, err := s.extKeyStore.GetCustomExtendedKeyUsageList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	return &extendedKeyUsagePB.GetCustomExtKeyUsageListResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}

// CreateCustomExtKeyUsage creates a new custom extended key usage
func (s *ServiceHandler) CreateCustomExtKeyUsage(ctx context.Context, req *extendedKeyUsagePB.CreateCustomExtKeyUsageRequest) (*extendedKeyUsagePB.CreateCustomExtKeyUsageResponse, error) {
	id, err := s.extKeyStore.CreateCustomExtendedKeyUsage(ctx, req.KeyUsage)
	if err != nil {
		return nil, err
	}

	return &extendedKeyUsagePB.CreateCustomExtKeyUsageResponse{
		Id: id.String(),
	}, nil
}

// UpdateCustomExtKeyUsage updates an existing custom extended key usage
func (s *ServiceHandler) UpdateCustomExtKeyUsage(ctx context.Context, req *extendedKeyUsagePB.UpdateCustomExtKeyUsageRequest) (*extendedKeyUsagePB.UpdateCustomExtKeyUsageResponse, error) {
	if err := s.extKeyStore.UpdateCustomExtendedKeyUsage(ctx, req.KeyUsage, req.UpdateMask); err != nil {
		return nil, err
	}
	return &extendedKeyUsagePB.UpdateCustomExtKeyUsageResponse{}, nil
}

// DeleteCustomExtKeyUsage deletes a custom extended key usage
func (s *ServiceHandler) DeleteCustomExtKeyUsage(ctx context.Context, req *extendedKeyUsagePB.DeleteCustomExtKeyUsageRequest) (*extendedKeyUsagePB.DeleteCustomExtKeyUsageResponse, error) {
	if err := s.extKeyStore.DeleteCustomExtendedKeyUsage(ctx, req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &extendedKeyUsagePB.DeleteCustomExtKeyUsageResponse{}, nil
}
