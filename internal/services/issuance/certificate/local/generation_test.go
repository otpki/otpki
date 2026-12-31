package local

import (
	"math"
	"testing"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/oopsie"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	"github.com/stretchr/testify/require"
)

func TestAuthorityCertificateGenerationRange(t *testing.T) {
	for _, generation := range []uint64{0, 1, math.MaxInt64} {
		params, err := authorityCertificateParams(uuid.New(), &certificatePB.CertificateAuthorityMetadata{
			CertificateAuthorityId: uuid.NewString(), Generation: generation,
		})
		require.NoError(t, err)
		require.Equal(t, generation > 0, params.Generation.Valid)
		if generation == math.MaxInt64 {
			require.Equal(t, int64(math.MaxInt64), params.Generation.Int64)
		}
	}
	for _, generation := range []uint64{uint64(math.MaxInt64) + 1, math.MaxUint64} {
		params, err := authorityCertificateParams(uuid.New(), &certificatePB.CertificateAuthorityMetadata{
			CertificateAuthorityId: uuid.NewString(), Generation: generation,
		})
		require.Error(t, err)
		require.Nil(t, params)
	}
}

func TestPersistCertificateRejectsGenerationBeforeDatabaseAccess(t *testing.T) {
	cert := &certificatePB.Certificate{
		CertificateChain: []*caPB.CertificateAuthorityArtifact{{}},
		AuthorityMetadata: &certificatePB.CertificateAuthorityMetadata{
			CertificateAuthorityId: uuid.NewString(), Generation: uint64(math.MaxInt64) + 1,
		},
	}
	// A nil database would panic if persistence reached transaction setup.
	result, err := NewStore(nil, nil).PersistCertificate(t.Context(), cert, false)
	require.Error(t, err)
	require.Equal(t, connect.CodeInvalidArgument, oopsie.ConnectCodeOf(err))
	require.Nil(t, result)

	result, err = NewStore(nil, nil).PersistCertificate(t.Context(), cert, true)
	require.NoError(t, err)
	require.Same(t, cert, result, "ephemeral certificates do not need a database generation")
}
