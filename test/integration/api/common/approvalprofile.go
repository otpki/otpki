package common

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	publicAuthPB "github.com/otpki/otpki/gen/otpki/public/auth/approval_profile/v1"
	"github.com/otpki/otpki/test/integration/api"
	"github.com/otpki/otpki/test/tools"
	"google.golang.org/protobuf/encoding/protojson"
)

func ApprovalProfileCreate(t *testing.T, client *api.Client, prof *authPB.ApprovalProfile) uuid.UUID {
	t.Helper()
	jsonReq, err := protojson.Marshal(prof)
	tools.FatalIf(t, err)
	resp, data := client.Post(t, "/v1/auth/approval-profiles", bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	pbResp := UnmarshalAnyProto[*publicAuthPB.CreateApprovalProfileResponse](t, data)
	return pbResp.GetIdUUID()
}

func ApprovalProfileDelete(t *testing.T, client *api.Client, id uuid.UUID) {
	t.Helper()
	deleteItem(t, client, "/v1/auth/approval-profiles/", id)
}
