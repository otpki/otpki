package auth

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/stretchr/testify/require"
)

func TestUserPrincipalJSONUsesUUIDStringsInAuthzView(t *testing.T) {
	t.Parallel()

	roleID := mustUUID(t, "550e8400-e29b-41d4-a716-446655440000")
	objectID := mustUUID(t, "6ba7b814-9dad-11d1-80b4-00c04fd430c8")

	role := &authPB.Role{
		Id:   roleID.String(),
		Name: "admin",
	}
	perm := &authPB.Permission{
		IsAllowed:    true,
		ResourceType: authPB.Resource_RESOURCE_ROLE,
		ActionType:   authPB.Action_ACTION_READ,
		ObjectId:     new(objectID.String()),
	}

	principal := UserPrincipal{
		Roles: []*authPB.Role{role},
		Permissions: map[uuid.UUID][]*authPB.Permission{
			roleID: {perm},
		},
	}

	raw, err := json.Marshal(principal)
	require.NoError(t, err)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded))

	roles, ok := decoded["roles"].([]any)
	require.True(t, ok)
	require.Len(t, roles, 1)

	roleObj, ok := roles[0].(map[string]any)
	require.True(t, ok)
	require.Equal(t, roleID.String(), roleObj["id"])

	permissions, ok := decoded["permissions"].(map[string]any)
	require.True(t, ok)

	rawPerms, ok := permissions[roleID.String()]
	require.True(t, ok)

	permList, ok := rawPerms.([]any)
	require.True(t, ok)
	require.Len(t, permList, 1)

	permObj, ok := permList[0].(map[string]any)
	require.True(t, ok)
	require.Equal(t, objectID.String(), permObj["object_id"])

	var roundTrip UserPrincipal
	require.NoError(t, json.Unmarshal(raw, &roundTrip))
	require.Len(t, roundTrip.Roles, 1)
	require.Equal(t, roleID, roundTrip.Roles[0].GetIdUUID())

	perms, ok := roundTrip.Permissions[roleID]
	require.True(t, ok)
	require.Len(t, perms, 1)
	require.Equal(t, uuid.NullUUID{UUID: objectID, Valid: true}, perms[0].GetObjectIdUUID())
}

func TestUserPrincipalJSONUsesNullObjectIDForWildcardPermission(t *testing.T) {
	t.Parallel()

	roleID := mustUUID(t, "550e8400-e29b-41d4-a716-446655440000")

	perm := &authPB.Permission{
		IsAllowed:    true,
		ResourceType: authPB.Resource_RESOURCE_ROLE,
		ActionType:   authPB.Action_ACTION_READ,
	}

	principal := UserPrincipal{
		Permissions: map[uuid.UUID][]*authPB.Permission{
			roleID: {perm},
		},
	}

	raw, err := json.Marshal(principal)
	require.NoError(t, err)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded))

	permissions, ok := decoded["permissions"].(map[string]any)
	require.True(t, ok)

	rawPerms, ok := permissions[roleID.String()]
	require.True(t, ok)

	permList, ok := rawPerms.([]any)
	require.True(t, ok)
	require.Len(t, permList, 1)

	permObj, ok := permList[0].(map[string]any)
	require.True(t, ok)
	require.Contains(t, permObj, "object_id")
	require.Nil(t, permObj["object_id"])

	var roundTrip UserPrincipal
	require.NoError(t, json.Unmarshal(raw, &roundTrip))

	perms, ok := roundTrip.Permissions[roleID]
	require.True(t, ok)
	require.Len(t, perms, 1)
	require.Equal(t, uuid.NullUUID{}, perms[0].GetObjectIdUUID())
}

func TestUserPrincipalJSONKeepsNilUUIDAsSpecificObjectID(t *testing.T) {
	t.Parallel()

	roleID := mustUUID(t, "550e8400-e29b-41d4-a716-446655440000")

	perm := &authPB.Permission{
		IsAllowed:    true,
		ResourceType: authPB.Resource_RESOURCE_ROLE,
		ActionType:   authPB.Action_ACTION_READ,
		ObjectId:     new(uuid.Nil.String()),
	}

	principal := UserPrincipal{
		Permissions: map[uuid.UUID][]*authPB.Permission{
			roleID: {perm},
		},
	}

	raw, err := json.Marshal(principal)
	require.NoError(t, err)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded))

	permissions, ok := decoded["permissions"].(map[string]any)
	require.True(t, ok)

	rawPerms, ok := permissions[roleID.String()]
	require.True(t, ok)

	permList, ok := rawPerms.([]any)
	require.True(t, ok)
	require.Len(t, permList, 1)

	permObj, ok := permList[0].(map[string]any)
	require.True(t, ok)
	require.Equal(t, uuid.Nil.String(), permObj["object_id"])

	var roundTrip UserPrincipal
	require.NoError(t, json.Unmarshal(raw, &roundTrip))

	perms, ok := roundTrip.Permissions[roleID]
	require.True(t, ok)
	require.Len(t, perms, 1)
	require.Equal(t, uuid.NullUUID{UUID: uuid.Nil, Valid: true}, perms[0].GetObjectIdUUID())
}
