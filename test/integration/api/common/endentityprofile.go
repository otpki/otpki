package common

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/google/uuid"
	profilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	endEntityProfilePB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity_profile/v1"
	"github.com/otpki/otpki/test/integration/api"
	"github.com/otpki/otpki/test/tools"
	"google.golang.org/protobuf/encoding/protojson"
)

func GetEndEntityProfile(t *testing.T, client *api.Client, profileID uuid.UUID) *endEntityProfilePB.GetEndEntityProfileResponse {
	t.Helper()
	resp, data := client.Get(t, fmt.Sprintf("/v1/issuance/profiles/end-entity/%s", profileID))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*endEntityProfilePB.GetEndEntityProfileResponse](t, data)
}

func EEProfileCreate(t *testing.T, client *api.Client, prof *profilePB.EndEntityProfile) uuid.UUID {
	t.Helper()
	EnsureX509EndEntityProfileDefaults(prof)
	req := endEntityProfilePB.CreateEndEntityProfileRequest{
		Profile: prof,
	}
	jsonReq, err := protojson.Marshal(req.Profile)
	tools.FatalIf(t, err)
	resp, data := client.Post(t, "/v1/issuance/profiles/end-entity", bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	pbResp := UnmarshalAnyProto[*endEntityProfilePB.CreateEndEntityProfileResponse](t, data)
	return pbResp.GetIdUUID()
}

func EEProfileUpdate(t *testing.T, client *api.Client, id uuid.UUID, prof *profilePB.EndEntityProfile) *endEntityProfilePB.UpdateEndEntityProfileResponse {
	t.Helper()
	prof.Id = id.String()
	EnsureX509EndEntityProfileDefaults(prof)
	req := endEntityProfilePB.UpdateEndEntityProfileRequest{
		Profile: prof,
	}
	jsonReq, err := protojson.Marshal(req.Profile)
	tools.FatalIf(t, err)
	resp, data := client.Put(t, fmt.Sprintf("/v1/issuance/profiles/end-entity/%s", id), bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*endEntityProfilePB.UpdateEndEntityProfileResponse](t, data)
}

func EEProfilePartialUpdate(t *testing.T, client *api.Client, id uuid.UUID, prof *profilePB.EndEntityProfile) *endEntityProfilePB.UpdateEndEntityProfileResponse {
	t.Helper()
	jsonReq, err := protojson.Marshal(prof)
	tools.FatalIf(t, err)
	resp, data := client.Patch(t, fmt.Sprintf("/v1/issuance/profiles/end-entity/%s", id), bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*endEntityProfilePB.UpdateEndEntityProfileResponse](t, data)
}

func EEProfileDelete(t *testing.T, client *api.Client, id uuid.UUID) {
	t.Helper()
	deleteItem(t, client, "/v1/issuance/profiles/end-entity/", id)
}
