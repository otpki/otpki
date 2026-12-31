package api

import (
	"context"

	certExtPB "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_extension/v1"
	certExtPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_extension/v1/certificate_extensionv1connect"
	"github.com/otpki/otpki/internal/services/issuance/certificateextension"
)

type ServiceHandler struct {
	certExtPBConnect.UnimplementedCertificateExtensionServiceHandler
	certExtStore certificateextension.Store
}

func NewServiceHandler(certExtStore certificateextension.Store) *ServiceHandler {
	return &ServiceHandler{certExtStore: certExtStore}
}

// GetCustomCertificateExtension retrieves a custom certificate extension by ID
func (s *ServiceHandler) GetCustomCertificateExtension(ctx context.Context, req *certExtPB.GetCustomCertificateExtensionRequest) (*certExtPB.GetCustomCertificateExtensionResponse, error) {
	ext, err := s.certExtStore.GetCustomCertificateExtension(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &certExtPB.GetCustomCertificateExtensionResponse{
		Extension: ext,
	}, nil
}

// GetCustomCertificateExtensionList retrieves a paginated list of custom certificate extensions
func (s *ServiceHandler) GetCustomCertificateExtensionList(ctx context.Context, req *certExtPB.GetCustomCertificateExtensionListRequest) (*certExtPB.GetCustomCertificateExtensionListResponse, error) {
	data, meta, err := s.certExtStore.GetCustomCertificateExtensionList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	return &certExtPB.GetCustomCertificateExtensionListResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}

// CreateCustomCertificateExtension creates a new custom certificate extension
func (s *ServiceHandler) CreateCustomCertificateExtension(ctx context.Context, req *certExtPB.CreateCustomCertificateExtensionRequest) (*certExtPB.CreateCustomCertificateExtensionResponse, error) {
	id, err := s.certExtStore.CreateCustomCertificateExtension(ctx, req.Extension)
	if err != nil {
		return nil, err
	}
	return &certExtPB.CreateCustomCertificateExtensionResponse{
		Id: id.String(),
	}, nil
}

// UpdateCustomCertificateExtension updates an existing custom certificate extension
func (s *ServiceHandler) UpdateCustomCertificateExtension(ctx context.Context, req *certExtPB.UpdateCustomCertificateExtensionRequest) (*certExtPB.UpdateCustomCertificateExtensionResponse, error) {
	if err := s.certExtStore.UpdateCustomCertificateExtension(ctx, req.Extension, req.UpdateMask); err != nil {
		return nil, err
	}
	return &certExtPB.UpdateCustomCertificateExtensionResponse{}, nil
}

// DeleteCustomCertificateExtension deletes a custom certificate extension
func (s *ServiceHandler) DeleteCustomCertificateExtension(ctx context.Context, req *certExtPB.DeleteCustomCertificateExtensionRequest) (*certExtPB.DeleteCustomCertificateExtensionResponse, error) {
	if err := s.certExtStore.DeleteCustomCertificateExtension(ctx, req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &certExtPB.DeleteCustomCertificateExtensionResponse{}, nil
}
