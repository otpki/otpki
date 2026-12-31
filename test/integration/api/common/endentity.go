package common

import (
	"bytes"
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	endEntityPB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1"
	"github.com/otpki/otpki/test/integration/api"
	"github.com/otpki/otpki/test/tools"
	"google.golang.org/protobuf/encoding/protojson"
)

func GetEE(t *testing.T, client *api.Client, eeID uuid.UUID) *endEntityPB.GetEndEntityResponse {
	t.Helper()
	resp, data := GetEERaw(t, client, eeID)
	api.CheckResponse(t, resp, data, 200)
	var pbResp endEntityPB.GetEndEntityResponse
	if err := protojson.Unmarshal(data, &pbResp); err != nil {
		t.Fatal(err)
	}
	return &pbResp
}

func GetEERaw(t *testing.T, client *api.Client, eeID uuid.UUID) (*http.Response, []byte) {
	t.Helper()
	return client.Get(t, "/v1/issuance/end-entities/"+fmt.Sprint(eeID))
}

func EECreate(t *testing.T, client *api.Client, ee *eePB.EndEntity) uuid.UUID {
	t.Helper()
	EnsureX509EndEntityDefaults(ee)
	jsonReq, err := protojson.Marshal(ee)
	tools.FatalIf(t, err)
	resp, data := client.Post(t, "/v1/issuance/end-entities", bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	pbResp := UnmarshalAnyProto[*endEntityPB.CreateEndEntityResponse](t, data)
	return pbResp.GetIdUUID()
}

func EEPartialUpdate(t *testing.T, client *api.Client, eeID uuid.UUID, ee *eePB.EndEntity) *endEntityPB.UpdateEndEntityResponse {
	t.Helper()
	resp, data := EEPartialUpdateRaw(t, client, eeID, ee)
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*endEntityPB.UpdateEndEntityResponse](t, data)
}

func EEPartialUpdateRaw(t *testing.T, client *api.Client, eeID uuid.UUID, ee *eePB.EndEntity) (*http.Response, []byte) {
	t.Helper()
	ee.Id = eeID.String()
	jsonReq, err := protojson.Marshal(ee)
	tools.FatalIf(t, err)
	return client.Patch(t, fmt.Sprintf("/v1/issuance/end-entities/%s", eeID), bytes.NewBuffer(jsonReq))
}

func EEDelete(t *testing.T, client *api.Client, eeID uuid.UUID) {
	t.Helper()
	deleteItem(t, client, "/v1/issuance/end-entities/", eeID)
}
