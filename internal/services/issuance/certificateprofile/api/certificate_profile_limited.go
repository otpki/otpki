package api

import (
	"context"

	certProfilePB "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_profile/v1"
	certProfilePBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_profile/v1/certificate_profilev1connect"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
)

type ServiceHandlerLimited struct {
	certProfilePBConnect.UnimplementedCertificateProfileServiceHandler
	certProfStore certificateprofile.Store
}

func NewServiceHandlerLimited(certProfStore certificateprofile.Store) *ServiceHandlerLimited {
	return &ServiceHandlerLimited{certProfStore: certProfStore}
}

func (s *ServiceHandlerLimited) GetCertificateProfile(ctx context.Context, req *certProfilePB.GetCertificateProfileRequest) (*certProfilePB.GetCertificateProfileResponse, error) {
	prof, err := s.certProfStore.GetCertificateProfile(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &certProfilePB.GetCertificateProfileResponse{Profile: prof}, nil
}

func (s *ServiceHandlerLimited) GetCertificateProfileList(ctx context.Context, req *certProfilePB.GetCertificateProfileListRequest) (*certProfilePB.GetCertificateProfileListResponse, error) {
	data, meta, err := s.certProfStore.GetCertificateProfileList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}

	return &certProfilePB.GetCertificateProfileListResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}
