package api

import (
	"context"

	certProfilePB "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_profile/v1"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
)

type ServiceHandler struct {
	*ServiceHandlerLimited
}

func NewServiceHandler(certProfStore certificateprofile.Store) *ServiceHandler {
	return &ServiceHandler{ServiceHandlerLimited: NewServiceHandlerLimited(certProfStore)}
}

func (s *ServiceHandler) CreateCertificateProfile(ctx context.Context, req *certProfilePB.CreateCertificateProfileRequest) (*certProfilePB.CreateCertificateProfileResponse, error) {
	id, err := s.certProfStore.CreateCertificateProfile(ctx, req.Profile)
	if err != nil {
		return nil, err
	}
	return &certProfilePB.CreateCertificateProfileResponse{Id: id.String()}, nil
}

func (s *ServiceHandler) UpdateCertificateProfile(ctx context.Context, req *certProfilePB.UpdateCertificateProfileRequest) (*certProfilePB.UpdateCertificateProfileResponse, error) {
	err := s.certProfStore.UpdateCertificateProfile(ctx, req.Profile, req.UpdateMask)
	if err != nil {
		return nil, err
	}
	return &certProfilePB.UpdateCertificateProfileResponse{}, nil
}

func (s *ServiceHandler) DeleteCertificateProfile(ctx context.Context, req *certProfilePB.DeleteCertificateProfileRequest) (*certProfilePB.DeleteCertificateProfileResponse, error) {
	err := s.certProfStore.DeleteCertificateProfile(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &certProfilePB.DeleteCertificateProfileResponse{}, nil
}
