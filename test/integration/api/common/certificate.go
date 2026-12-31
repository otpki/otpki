package common

import (
	"testing"

	certificatev1 "github.com/otpki/otpki/gen/otpki/public/issuance/certificate/v1"
	"github.com/otpki/otpki/test/integration/api"
)

func GetCertificateByID(t *testing.T, client *api.Client, id string) *certificatev1.GetCertificateResponse {
	t.Helper()
	resp, data := client.Get(t, "/v1/issuance/certificates/"+id)
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*certificatev1.GetCertificateResponse](t, data)
}
