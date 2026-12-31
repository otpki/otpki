package role

import (
	"testing"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
)

func TestPermissionUnknownEnumValuesRoundTrip(t *testing.T) {
	t.Parallel()

	const (
		pluginResource authPB.Resource = 20_001
		pluginAction   authPB.Action   = 20_002
	)
	permission := &authPB.Permission{
		Id:           uuid.NewString(),
		RoleId:       uuid.NewString(),
		IsAllowed:    true,
		ResourceType: pluginResource,
		ActionType:   pluginAction,
	}

	model, err := PermissionProtoToModel(permission)
	if err != nil {
		t.Fatal(err)
	}
	if model.ResourceType != int32(pluginResource) || model.ActionType != int32(pluginAction) {
		t.Fatalf("database model lost plugin enum values: resource=%d action=%d", model.ResourceType, model.ActionType)
	}

	roundTripped, err := PermissionModelToProto(model)
	if err != nil {
		t.Fatal(err)
	}
	if roundTripped.ResourceType != pluginResource || roundTripped.ActionType != pluginAction {
		t.Fatalf("protobuf model lost plugin enum values: resource=%d action=%d", roundTripped.ResourceType, roundTripped.ActionType)
	}
}
