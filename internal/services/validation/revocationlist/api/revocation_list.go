package api

import (
	"context"

	revocation_listv1 "github.com/otpki/otpki/gen/otpki/public/validation/revocation_list/v1"
	"github.com/otpki/otpki/gen/otpki/public/validation/revocation_list/v1/revocation_listv1connect"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	revocationlistVS "github.com/otpki/otpki/internal/services/validation/revocationlist/local"
	"google.golang.org/genproto/googleapis/api/httpbody"
)

type ServiceHandler struct {
	revocation_listv1connect.UnimplementedRevocationListServiceHandler
	crlService *revocationlistVS.CacheService
}

func NewServiceHandler(crlService *revocationlistVS.CacheService) *ServiceHandler {
	return &ServiceHandler{crlService: crlService}
}

func (s *ServiceHandler) GetRevocationList(ctx context.Context, req *revocation_listv1.GetRevocationListRequest) (*revocation_listv1.GetRevocationListResponse, error) {
	result, err := s.crlService.GetRevocationList(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &revocation_listv1.GetRevocationListResponse{RevocationList: certificateauthority.RevocationListx509ToProto(result)}, nil
}

// CRLDistributionPoint endpoint for the CA
func (s *ServiceHandler) CRLDistributionPoint(ctx context.Context, req *revocation_listv1.CRLDistributionPointRequest) (*httpbody.HttpBody, error) {
	revocationList, err := s.crlService.GetByCdp(ctx, req)
	if err != nil {
		return nil, err
	}
	return &httpbody.HttpBody{
		ContentType: "application/pkix-crl",
		Data:        revocationList.Raw,
	}, nil
}
