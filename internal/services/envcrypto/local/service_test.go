package local_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	mock_database "github.com/otpki/otpki/internal/database/mocks"
	"github.com/otpki/otpki/internal/services/envcrypto/local"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestService_RoundTrip(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	store := mock_database.NewMockQuerier(ctrl)
	svc := local.NewService(store, "env-token-1")

	store.EXPECT().SelectEnvCryptoWrappedDEK(gomock.Any()).Return(nil, pgx.ErrNoRows).Times(1)
	store.EXPECT().SelectOrInsertEnvCryptoWrappedDEK(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, wrapped []byte) ([]byte, error) {
			return wrapped, nil
		},
	).Times(1)

	encrypted, err := svc.EncryptWithEnvironmentToken(t.Context(), []byte("secret-value"))
	require.NoError(t, err)
	require.NotEmpty(t, encrypted)

	plain, err := svc.DecryptWithEnvironmentToken(t.Context(), encrypted)
	require.NoError(t, err)
	require.Equal(t, []byte("secret-value"), plain)
}

func TestService_ExistingDEK(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	store := mock_database.NewMockQuerier(ctrl)
	svc := local.NewService(store, "env-token-1")

	// First call creates the DEK via the insert path, second service instance
	// finds it through the plain select (no write needed, read-only safe).
	store.EXPECT().SelectEnvCryptoWrappedDEK(gomock.Any()).Return(nil, pgx.ErrNoRows).Times(1)
	var stored []byte
	store.EXPECT().SelectOrInsertEnvCryptoWrappedDEK(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, wrapped []byte) ([]byte, error) {
			stored = wrapped
			return wrapped, nil
		},
	).Times(1)

	encrypted, err := svc.EncryptWithEnvironmentToken(t.Context(), []byte("secret-value"))
	require.NoError(t, err)

	svc2 := local.NewService(store, "env-token-1")
	store.EXPECT().SelectEnvCryptoWrappedDEK(gomock.Any()).Return(stored, nil).Times(1)

	plain, err := svc2.DecryptWithEnvironmentToken(t.Context(), encrypted)
	require.NoError(t, err)
	require.Equal(t, []byte("secret-value"), plain)
}

func TestService_EmptyPasswordAllowed(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	store := mock_database.NewMockQuerier(ctrl)
	svc := local.NewService(store, "")

	store.EXPECT().SelectEnvCryptoWrappedDEK(gomock.Any()).Return(nil, pgx.ErrNoRows).Times(1)
	store.EXPECT().SelectOrInsertEnvCryptoWrappedDEK(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, wrapped []byte) ([]byte, error) {
			return wrapped, nil
		},
	).Times(1)

	encrypted, err := svc.EncryptWithEnvironmentToken(t.Context(), []byte("secret-value"))
	require.NoError(t, err)
	require.NotEmpty(t, encrypted)
}

func TestService_StoreError(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	store := mock_database.NewMockQuerier(ctrl)
	svc := local.NewService(store, "env-token-1")

	store.EXPECT().SelectEnvCryptoWrappedDEK(gomock.Any()).Return(nil, errors.New("db unavailable")).Times(1)

	_, err := svc.EncryptWithEnvironmentToken(t.Context(), []byte("secret-value"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "selecting envcrypto wrapped DEK")
}
