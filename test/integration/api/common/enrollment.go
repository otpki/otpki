package common

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	enrollerPB "github.com/otpki/otpki/gen/otpki/public/enrollment/enroller/v1"
	certificatev1 "github.com/otpki/otpki/gen/otpki/public/issuance/certificate/v1"
	"github.com/otpki/otpki/test/integration/api"
	"github.com/otpki/otpki/test/tools"
	"google.golang.org/protobuf/encoding/protojson"
)

func CreateEnrollment(t *testing.T, client *api.Client, enrollReq *enrollPB.EnrollmentRequest) *enrollPB.EnrollmentResponse {
	t.Helper()
	return enroll(t, client, enrollReq, nil, "", "")
}

func CreateEnrollmentWithEndEntity(t *testing.T, client *api.Client, enrollReq *enrollPB.EnrollmentRequest, endEntity *eePB.EndEntity) *enrollPB.EnrollmentResponse {
	t.Helper()
	return enroll(t, client, enrollReq, endEntity, "", "")
}

func CreateEnrollmentForExistingEndEntity(t *testing.T, client *api.Client, enrollReq *enrollPB.EnrollmentRequest) *enrollPB.EnrollmentResponse {
	t.Helper()
	return enroll(t, client, enrollReq, nil, "", "")
}

func CreateEnrollmentForExistingEndEntityWithLogin(t *testing.T, client *api.Client, enrollReq *enrollPB.EnrollmentRequest, loginID, password string) *enrollPB.EnrollmentResponse {
	t.Helper()
	return enroll(t, client, enrollReq, nil, loginID, password)
}

func CreateEnrollmentRaw(t *testing.T, client *api.Client, enrollReq *enrollPB.EnrollmentRequest, endEntity *eePB.EndEntity) (*http.Response, []byte) {
	t.Helper()
	return enrollRaw(t, client, enrollReq, endEntity, "", "")
}

func CreateEnrollmentForExistingEndEntityRaw(t *testing.T, client *api.Client, enrollReq *enrollPB.EnrollmentRequest, loginID, password string) (*http.Response, []byte) {
	t.Helper()
	return enrollRaw(t, client, enrollReq, nil, loginID, password)
}

func enroll(t *testing.T, client *api.Client, enrollReq *enrollPB.EnrollmentRequest, endEntity *eePB.EndEntity, loginID, password string) *enrollPB.EnrollmentResponse {
	t.Helper()
	resp, data := enrollRaw(t, client, enrollReq, endEntity, loginID, password)
	api.CheckResponse(t, resp, data, 200)
	pResp := UnmarshalAnyProto[*enrollerPB.EnrollResponse](t, data)
	return pResp.Enrollment
}

func enrollRaw(t *testing.T, client *api.Client, enrollReq *enrollPB.EnrollmentRequest, endEntity *eePB.EndEntity, loginID, password string) (*http.Response, []byte) {
	t.Helper()
	if endEntity != nil {
		EnsureX509EndEntityDefaults(endEntity)
	}
	jsonReq, err := protojson.Marshal(&enrollerPB.EnrollRequest{
		Enrollment: enrollReq,
		EndEntity:  endEntity,
		LoginId:    loginID,
		Password:   password,
	})
	tools.FatalIf(t, err)
	return client.Post(t, "/v1/enrollment", bytes.NewBuffer(jsonReq))
}

func RevokeEndEntityCertificate(t *testing.T, client *api.Client, _, issuedCertID uuid.UUID) *certificatev1.RevokeCertificatesResponse {
	t.Helper()
	jsonReq, err := protojson.Marshal(&certificatev1.RevokeCertificatesRequest{
		CertificateIds:       []string{issuedCertID.String()},
		RevocationReasonCode: strings.ToLower(strings.TrimPrefix(x509pb.RevocationReasonCode_REVOCATION_REASON_CODE_CERTIFICATE_HOLD.String(), "REVOCATION_REASON_CODE_")),
	})
	tools.FatalIf(t, err)
	resp, data := client.Post(t, "/v1/issuance/certificates/revoke", bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*certificatev1.RevokeCertificatesResponse](t, data)
}

func RevokeExternalCertificate(t *testing.T, client *api.Client, req *certificatev1.RevokeCertificateBySerialRequest) *certificatev1.RevokeCertificateBySerialResponse {
	t.Helper()
	jsonReq, err := protojson.Marshal(req)
	tools.FatalIf(t, err)
	path := fmt.Sprintf("/v1/issuance/certificates/by-serial-number/%s/revoke", req.CertificateSerialNumber)
	resp, data := client.Post(t, path, bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*certificatev1.RevokeCertificateBySerialResponse](t, data)
}
