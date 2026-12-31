package api

import (
	"context"

	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	enrollmentv1 "github.com/otpki/otpki/gen/otpki/public/enrollment/enroller/v1"
	"github.com/otpki/otpki/gen/otpki/public/enrollment/enroller/v1/enrollerv1connect"
	"github.com/otpki/otpki/internal/services/enrollment/enroller"
)

type ServiceHandler struct {
	enrollerv1connect.UnimplementedEnrollerServiceHandler
	enroller enroller.Service
}

func NewServiceHandler(e enroller.Service) *ServiceHandler {
	return &ServiceHandler{enroller: e}
}

func (s *ServiceHandler) Enroll(ctx context.Context, req *enrollmentv1.EnrollRequest) (*enrollmentv1.EnrollResponse, error) {
	response, err := s.enroller.Enroll(ctx, &enroller.EnrollRequest{
		Enrollment:          req.Enrollment,
		EndEntity:           req.EndEntity,
		LoginID:             req.LoginId,
		Password:            req.Password,
		Protocol:            certificatePB.IssuingProtocol_ISSUING_PROTOCOL_API,
		ValidatePassword:    true,
		RequestID:           req.Enrollment.GetRequestId(),
		EndEntityUpdateMask: req.EndEntityUpdateMask,
	})
	if err != nil {
		return nil, err
	}
	return &enrollmentv1.EnrollResponse{Enrollment: response}, nil
}

func (s *ServiceHandler) GetEnrollmentStatus(ctx context.Context, req *enrollmentv1.GetEnrollmentStatusRequest) (*enrollmentv1.GetEnrollmentStatusResponse, error) {
	response, err := s.enroller.GetEnrollmentStatus(ctx, &enroller.GetEnrollmentStatusRequest{
		EndEntityID: req.EndEntityId,
		LoginID:     req.LoginId,
		RequestID:   req.RequestId,
		Password:    req.Password,
	})
	if err != nil {
		return nil, err
	}
	return &enrollmentv1.GetEnrollmentStatusResponse{Enrollment: response}, nil
}
