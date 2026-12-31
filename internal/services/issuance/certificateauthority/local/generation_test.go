package local

import (
	"context"
	"errors"
	"math"
	"testing"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/oopsie"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	"github.com/otpki/otpki/internal/database"
	"github.com/stretchr/testify/require"
)

type generationQuerier struct {
	database.Querier
	next int64
	err  error
}

func (q generationQuerier) SelectNextCertificateAuthorityLinkGeneration(context.Context, uuid.UUID) (int64, error) {
	return q.next, q.err
}

func TestNextLinkGenerationRange(t *testing.T) {
	for _, tc := range []struct {
		next int64
		want uint64
	}{
		{0, 0},
		{1, 1},
		{math.MaxInt32, math.MaxInt32},
		{math.MaxInt32 + 1, math.MaxInt32 + 1},
		{math.MaxInt64, math.MaxInt64},
	} {
		next, err := NewStore(generationQuerier{next: tc.next}, nil).NextCertificateAuthorityLinkGeneration(t.Context(), uuid.New())
		require.NoError(t, err)
		require.Equal(t, tc.want, next)
	}
	for _, next := range []int64{-1, math.MinInt64} {
		result, err := NewStore(generationQuerier{next: next}, nil).NextCertificateAuthorityLinkGeneration(t.Context(), uuid.New())
		require.Error(t, err)
		require.Equal(t, connect.CodeInvalidArgument, oopsie.ConnectCodeOf(err))
		require.Zero(t, result)
	}
	dbErr := errors.New("database failure")
	_, err := NewStore(generationQuerier{err: dbErr}, nil).NextCertificateAuthorityLinkGeneration(t.Context(), uuid.New())
	require.ErrorIs(t, err, dbErr)
}

func TestPersistLinkRejectsGenerationBeforeDatabaseAccess(t *testing.T) {
	for _, generation := range []uint64{uint64(math.MaxInt64) + 1, math.MaxUint64} {
		cert := &certificatePB.Certificate{CertificateChain: []*caPB.CertificateAuthorityArtifact{{Format: "test", Data: []byte{1}}}}
		// A nil database would panic if persistence reached transaction setup.
		result, err := NewStore(nil, nil).PersistCertificateAuthorityLinkCertificate(t.Context(), uuid.New(), cert, generation, uuid.New(), uuid.NullUUID{}, uuid.New())
		require.Error(t, err)
		require.Equal(t, connect.CodeInvalidArgument, oopsie.ConnectCodeOf(err))
		require.Nil(t, result)
	}
}
