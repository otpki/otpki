package api

import (
	"context"

	versionv1 "github.com/otpki/otpki/gen/otpki/public/version/v1"
	versionPBConnect "github.com/otpki/otpki/gen/otpki/public/version/v1/versionv1connect"
	"github.com/otpki/otpki/internal/services/issuance/version"
)

type ServiceHandler struct {
	versionPBConnect.UnimplementedVersionServiceHandler
	versionService version.Service
}

func NewServiceHandler(versionService version.Service) *ServiceHandler {
	return &ServiceHandler{versionService: versionService}
}

func (s *ServiceHandler) Version(_ context.Context, _ *versionv1.VersionRequest) (*versionv1.VersionResponse, error) {
	return &versionv1.VersionResponse{
		Version: s.versionService.Version(),
	}, nil
}
