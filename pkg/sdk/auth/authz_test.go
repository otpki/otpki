package auth

import (
	"context"
	"testing"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/stretchr/testify/require"
)

func TestRequirePermissionObjectIDBehavior(t *testing.T) {
	t.Parallel()

	objectID := mustUUID(t, "550e8400-e29b-41d4-a716-446655440000")
	otherObjectID := mustUUID(t, "6ba7b814-9dad-11d1-80b4-00c04fd430c8")

	tests := []struct {
		name      string
		objectID  uuid.UUID
		perms     []*authPB.Permission
		wantError bool
	}{
		{
			name:     "zero uuid request means no object id for generated wrappers",
			objectID: uuid.UUID{},
			perms: []*authPB.Permission{
				{
					IsAllowed:    true,
					ResourceType: authPB.Resource_RESOURCE_END_ENTITY,
					ActionType:   authPB.Action_ACTION_READ,
				},
			},
		},
		{
			name:      "nil uuid permission is object-specific, not wildcard",
			objectID:  objectID,
			wantError: true,
			perms: []*authPB.Permission{
				{
					IsAllowed:    true,
					ResourceType: authPB.Resource_RESOURCE_END_ENTITY,
					ActionType:   authPB.Action_ACTION_READ,
					ObjectId:     new(uuid.Nil.String()),
				},
			},
		},
		{
			name:     "matching uuid-specific permission allows",
			objectID: objectID,
			perms: []*authPB.Permission{
				{
					IsAllowed:    true,
					ResourceType: authPB.Resource_RESOURCE_END_ENTITY,
					ActionType:   authPB.Action_ACTION_READ,
					ObjectId:     new(objectID.String()),
				},
			},
		},
		{
			name:      "mismatched uuid-specific permission denies",
			objectID:  objectID,
			wantError: true,
			perms: []*authPB.Permission{
				{
					IsAllowed:    true,
					ResourceType: authPB.Resource_RESOURCE_END_ENTITY,
					ActionType:   authPB.Action_ACTION_READ,
					ObjectId:     new(otherObjectID.String()),
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := WithUserPrincipal(context.Background(), &UserPrincipal{
				Permissions: map[uuid.UUID][]*authPB.Permission{
					uuid.New(): tt.perms,
				},
			})

			err := RequirePermission(
				ctx,
				authPB.Resource_RESOURCE_END_ENTITY,
				authPB.Action_ACTION_READ,
				tt.objectID,
			)
			if tt.wantError {
				require.Error(t, err)
				require.ErrorIs(t, err, ErrUnauthorized)
				return
			}

			require.NoError(t, err)
		})
	}
}

func mustUUID(t *testing.T, value string) uuid.UUID {
	t.Helper()

	parsed, err := uuid.Parse(value)
	require.NoError(t, err)
	return parsed
}
