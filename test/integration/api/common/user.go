package common

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	publicAuthPB "github.com/otpki/otpki/gen/otpki/public/auth/user/v1"
	"github.com/otpki/otpki/test/integration/api"
	"github.com/otpki/otpki/test/tools"
	"google.golang.org/protobuf/encoding/protojson"
)

func GetCurrentUser(t *testing.T, client *api.Client) *authPB.User {
	t.Helper()
	resp, data := client.Get(t, "/v1/auth/users/me")
	api.CheckResponse(t, resp, data, 200)
	pbResp := UnmarshalAnyProto[*publicAuthPB.GetCurrentUserResponse](t, data)
	return pbResp.User
}

func UserCreate(t *testing.T, client *api.Client, user *authPB.User) uuid.UUID {
	t.Helper()
	jsonReq, err := protojson.Marshal(user)
	tools.FatalIf(t, err)
	resp, data := client.Post(t, "/v1/auth/users", bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	pbResp := UnmarshalAnyProto[*publicAuthPB.CreateUserResponse](t, data)
	return pbResp.GetIdUUID()
}
