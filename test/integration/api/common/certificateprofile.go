package common

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/google/uuid"
	profilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_profile/v1"
	"github.com/otpki/otpki/test/integration/api"
	"github.com/otpki/otpki/test/tools"
	"google.golang.org/protobuf/encoding/protojson"
)

func GetCertificateProfile(t *testing.T, client *api.Client, profileID uuid.UUID) *certProfilePB.GetCertificateProfileResponse {
	t.Helper()
	resp, data := client.Get(t, fmt.Sprintf("/v1/issuance/profiles/certificate/%s", profileID))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*certProfilePB.GetCertificateProfileResponse](t, data)
}

func CertProfileCreate(t *testing.T, client *api.Client, prof *profilePB.CertificateProfile) uuid.UUID {
	t.Helper()
	EnsureX509CertificateProfileDefaults(prof)
	req := certProfilePB.CreateCertificateProfileRequest{
		Profile: prof,
	}
	jsonReq, err := protojson.Marshal(req.Profile)
	tools.FatalIf(t, err)
	resp, data := client.Post(t, "/v1/issuance/profiles/certificate", bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	pbResp := UnmarshalAnyProto[*certProfilePB.CreateCertificateProfileResponse](t, data)
	return pbResp.GetIdUUID()
}

func CertProfileUpdate(t *testing.T, client *api.Client, id uuid.UUID, prof *profilePB.CertificateProfile) *certProfilePB.UpdateCertificateProfileResponse {
	t.Helper()
	prof.Id = id.String()
	EnsureX509CertificateProfileDefaults(prof)
	req := certProfilePB.UpdateCertificateProfileRequest{
		Profile: prof,
	}
	jsonReq, err := protojson.Marshal(req.Profile)
	tools.FatalIf(t, err)
	resp, data := client.Put(t, fmt.Sprintf("/v1/issuance/profiles/certificate/%s", id), bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*certProfilePB.UpdateCertificateProfileResponse](t, data)
}

func CertProfilePartialUpdate(t *testing.T, client *api.Client, id uuid.UUID, prof *profilePB.CertificateProfile) *certProfilePB.UpdateCertificateProfileResponse {
	t.Helper()
	jsonReq, err := protojson.Marshal(prof)
	tools.FatalIf(t, err)
	resp, data := client.Patch(t, fmt.Sprintf("/v1/issuance/profiles/certificate/%s", id), bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*certProfilePB.UpdateCertificateProfileResponse](t, data)
}

func CertProfileDelete(t *testing.T, client *api.Client, id uuid.UUID) {
	t.Helper()
	deleteItem(t, client, "/v1/issuance/profiles/certificate/", id)
}
