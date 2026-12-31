package api

import (
	"context"

	certificatev1 "github.com/otpki/otpki/gen/otpki/public/validation/certificate/v1"
	"github.com/otpki/otpki/gen/otpki/public/validation/certificate/v1/certificatev1connect"
	certificateVS "github.com/otpki/otpki/internal/services/validation/certificate/local"
	"google.golang.org/genproto/googleapis/api/httpbody"
)

type ServiceHandler struct {
	certificatev1connect.UnimplementedCertificateServiceHandler
	certService *certificateVS.CacheService
}

func NewServiceHandler(certService *certificateVS.CacheService) *ServiceHandler {
	return &ServiceHandler{certService: certService}
}

// IssuerUrl endpoint for the CA
func (s *ServiceHandler) GetCertificate(ctx context.Context, req *certificatev1.GetCertificateRequest) (*httpbody.HttpBody, error) {
	certRaw, err := s.certService.GetCertificate(ctx, req.GetCertificateIdUUID())
	if err != nil {
		return nil, err
	}
	return &httpbody.HttpBody{
		ContentType: "application/pkix-cert",
		Data:        certRaw,
	}, nil
}
