package api

import (
	"context"

	caPB "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_authority/v1"
	caPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_authority/v1/certificate_authorityv1connect"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
)

type ServiceHandlerLimited struct {
	caPBConnect.UnimplementedCertificateAuthorityServiceHandler
	caStore certificateauthority.Store
}

func NewServiceHandlerLimited(caStore certificateauthority.Store) *ServiceHandlerLimited {
	return &ServiceHandlerLimited{caStore: caStore}
}

func (s *ServiceHandlerLimited) GetCertificateAuthority(ctx context.Context, req *caPB.GetCertificateAuthorityRequest) (*caPB.GetCertificateAuthorityResponse, error) {
	ca, err := s.caStore.GetCertificateAuthority(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &caPB.GetCertificateAuthorityResponse{CertificateAuthority: ca}, nil
}

func (s *ServiceHandlerLimited) GetCertificateAuthorityList(ctx context.Context, req *caPB.GetCertificateAuthorityListRequest) (*caPB.GetCertificateAuthorityListResponse, error) {
	data, meta, err := s.caStore.GetCertificateAuthorityList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	return &caPB.GetCertificateAuthorityListResponse{Data: data, Pagination: meta}, nil
}
