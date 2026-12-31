package common

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/google/uuid"
	publisherv1 "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	publisherPB "github.com/otpki/otpki/gen/otpki/public/issuance/publisher/v1"
	"github.com/otpki/otpki/test/integration/api"
	"github.com/otpki/otpki/test/tools"
	"google.golang.org/protobuf/encoding/protojson"
)

func GetPublisher(t *testing.T, client *api.Client, id uuid.UUID) *publisherPB.GetPublisherResponse {
	t.Helper()
	resp, data := client.Get(t, "/v1/issuance/publishers/"+fmt.Sprint(id))
	api.CheckResponse(t, resp, data, 200)
	var pbResp publisherPB.GetPublisherResponse
	if err := protojson.Unmarshal(data, &pbResp); err != nil {
		t.Fatal(err)
	}
	return &pbResp
}

func PublisherCreate(t *testing.T, client *api.Client, pub *publisherv1.Publisher) *publisherPB.CreatePublisherResponse {
	t.Helper()
	jsonReq, err := protojson.Marshal(pub)
	tools.FatalIf(t, err)
	resp, data := client.Post(t, "/v1/issuance/publishers", bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*publisherPB.CreatePublisherResponse](t, data)
}

func PublisherDelete(t *testing.T, client *api.Client, id uuid.UUID) {
	t.Helper()
	deleteItem(t, client, "/v1/issuance/publishers/", id)
}
