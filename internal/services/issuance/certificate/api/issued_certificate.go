package api

import (
	"context"
	"time"

	certificatePB "github.com/otpki/otpki/gen/otpki/public/issuance/certificate/v1"
	certificatePBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/certificate/v1/certificatev1connect"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/pkg/converters"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type ServiceHandler struct {
	certificatePBConnect.UnimplementedCertificateServiceHandler
	certificateStore certificate.Store
}

func NewServiceHandler(certificateStore certificate.Store) *ServiceHandler {
	return &ServiceHandler{certificateStore: certificateStore}
}

func (s *ServiceHandler) GetCertificate(ctx context.Context, req *certificatePB.GetCertificateRequest) (*certificatePB.GetCertificateResponse, error) {
	certificate, err := s.certificateStore.GetCertificate(ctx, req.GetCertificateIdUUID())
	if err != nil {
		return nil, err
	}
	return &certificatePB.GetCertificateResponse{Certificate: certificate}, nil
}

func (s *ServiceHandler) GetCertificateBySerialNumber(ctx context.Context, req *certificatePB.GetCertificateBySerialNumberRequest) (*certificatePB.GetCertificateBySerialNumberResponse, error) {
	certificate, err := s.certificateStore.GetCertificateBySerialNumber(ctx, string(req.SerialNumber))
	if err != nil {
		return nil, err
	}
	return &certificatePB.GetCertificateBySerialNumberResponse{Certificate: certificate}, nil
}

func (s *ServiceHandler) GetCertificateList(ctx context.Context, req *certificatePB.GetCertificateListRequest) (*certificatePB.GetCertificateListResponse, error) {
	data, pagination, err := s.certificateStore.GetCertificateList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	return &certificatePB.GetCertificateListResponse{Data: data, Pagination: pagination}, nil
}

func (s *ServiceHandler) RevokeCertificates(ctx context.Context, req *certificatePB.RevokeCertificatesRequest) (*certificatePB.RevokeCertificatesResponse, error) {
	workItems, err := s.certificateStore.RevokeCertificates(ctx, req.GetCertificateIdsUUID(), req.RevocationReasonCode)
	if err != nil {
		return nil, err
	}
	ids, err := converters.ConvertUUIDSliceToProto(workItems)
	if err != nil {
		return nil, err
	}
	return &certificatePB.RevokeCertificatesResponse{WorkItemIds: ids}, nil
}

func (s *ServiceHandler) RevokeCertificateBySerial(ctx context.Context, req *certificatePB.RevokeCertificateBySerialRequest) (*certificatePB.RevokeCertificateBySerialResponse, error) {
	workItem, err := s.certificateStore.RevokeCertificateBySerial(ctx, certificate.RevokeBySerialRequest{
		SerialNumber:           req.CertificateSerialNumber,
		RevocationReason:       req.RevocationReasonCode,
		RevokedAt:              timestampToTime(req.RevokedAt),
		CertificateNotAfter:    timestampToTime(req.CertificateNotAfter),
		CertificateAuthorityID: req.GetCertificateAuthorityIdUUID(),
		IssuerKeyHash:          req.IssuerKeyHash,
		KeyID:                  req.GetKeyIdUUID(),
	})
	if err != nil {
		return nil, err
	}
	workItemID, err := converters.ConvertNullUUIDToProto(workItem)
	if err != nil {
		return nil, err
	}
	return &certificatePB.RevokeCertificateBySerialResponse{WorkItemId: workItemID}, nil
}

func timestampToTime(value *timestamppb.Timestamp) *time.Time {
	if value == nil {
		return nil
	}
	return new(value.AsTime())
}
