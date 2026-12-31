package api

import (
	"context"

	clientcertPB "github.com/otpki/otpki/gen/otpki/public/auth/client_cert/v1"
	clientcertPBConnect "github.com/otpki/otpki/gen/otpki/public/auth/client_cert/v1/client_certv1connect"
	"github.com/otpki/otpki/internal/services/auth/clientcert"
)

type ServiceHandler struct {
	clientcertPBConnect.UnimplementedClientCertificateServiceHandler
	store   clientcert.Store
	service clientcert.Service
}

func NewServiceHandler(store clientcert.Store, service clientcert.Service) *ServiceHandler {
	return &ServiceHandler{store: store, service: service}
}

func (s *ServiceHandler) GetIssuer(ctx context.Context, req *clientcertPB.GetIssuerRequest) (*clientcertPB.GetIssuerResponse, error) {
	issuer, err := s.store.GetIssuerCertificate(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &clientcertPB.GetIssuerResponse{
		Issuer: issuer,
	}, nil
}

func (s *ServiceHandler) GetIssuerList(ctx context.Context, req *clientcertPB.GetIssuerListRequest) (*clientcertPB.GetIssuerListResponse, error) {
	data, meta, err := s.store.GetIssuerList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	return &clientcertPB.GetIssuerListResponse{Data: data, Pagination: meta}, nil
}

func (s *ServiceHandler) CreateIssuer(ctx context.Context, req *clientcertPB.CreateIssuerRequest) (*clientcertPB.CreateIssuerResponse, error) {
	issuer, err := s.store.CreateIssuer(ctx, req.Name, req.GetKeyIdUUID())
	if err != nil {
		return nil, err
	}
	return &clientcertPB.CreateIssuerResponse{
		Issuer: issuer,
	}, nil
}

func (s *ServiceHandler) DeleteIssuer(ctx context.Context, req *clientcertPB.DeleteIssuerRequest) (*clientcertPB.DeleteIssuerResponse, error) {
	if err := s.store.DeleteIssuer(ctx, req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &clientcertPB.DeleteIssuerResponse{}, nil
}

func (s *ServiceHandler) MintClientCertificate(ctx context.Context, req *clientcertPB.MintClientCertificateRequest) (*clientcertPB.MintClientCertificateResponse, error) {
	resp, err := s.service.MintClientCertificate(ctx, req)
	if err != nil {
		return nil, err
	}
	return resp, nil
}
