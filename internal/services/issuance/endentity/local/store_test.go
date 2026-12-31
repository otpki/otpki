package local_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	mock_database "github.com/otpki/otpki/internal/database/mocks"
	"github.com/otpki/otpki/internal/services/issuance/endentity/local"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestStore_ExpireEndEntityPasswords(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	db := mock_database.NewMockQuerier(ctrl)
	store := local.NewStore(db, nil, nil, nil, nil)

	expired := []uuid.UUID{uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())}
	db.EXPECT().ExpireEndEntityPasswords(gomock.Any(), sqlDB.ExpireEndEntityPasswordsParams{
		GeneratedStatus: int32(eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED),
		NewStatus:       int32(eePB.EndEntityStatus_END_ENTITY_STATUS_NEW),
		BatchSize:       10000,
	}).Return(expired, nil).Times(1)

	got, err := store.ExpireEndEntityPasswords(t.Context())
	require.NoError(t, err)
	require.Equal(t, expired, got)
}

func TestStore_ExpireEndEntityPasswordsError(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	db := mock_database.NewMockQuerier(ctrl)
	store := local.NewStore(db, nil, nil, nil, nil)

	db.EXPECT().ExpireEndEntityPasswords(gomock.Any(), gomock.Any()).Return(nil, errors.New("db down")).Times(1)

	got, err := store.ExpireEndEntityPasswords(t.Context())
	require.Error(t, err)
	require.Nil(t, got)
}
