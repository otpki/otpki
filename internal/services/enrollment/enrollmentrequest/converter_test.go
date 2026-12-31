package enrollmentrequest

import (
	"math"
	"testing"

	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/stretchr/testify/require"
)

func TestModelToProtoPreservesRepresentableEnums(t *testing.T) {
	// Unknown enum numbers within int32 remain representable for compatibility.
	for _, value := range []int64{math.MinInt32, -1, 0, 1, 3, 1000, math.MaxInt32} {
		record, err := ModelToProto(&sqlDB.EnrollmentRequest{Status: value, Protocol: value})
		require.NoError(t, err)
		require.Equal(t, value, int64(record.Status))
		require.Equal(t, value, int64(record.Protocol))
	}
}

func TestModelToProtoRejectsEnumOverflow(t *testing.T) {
	for _, value := range []int64{math.MinInt64, math.MinInt32 - 1, math.MaxInt32 + 1, 1<<32 + 1, math.MaxInt64} {
		record, err := ModelToProto(&sqlDB.EnrollmentRequest{Status: value})
		require.ErrorContains(t, err, "status")
		require.Nil(t, record)
		record, err = ModelToProto(&sqlDB.EnrollmentRequest{Protocol: value})
		require.ErrorContains(t, err, "protocol")
		require.Nil(t, record)
	}
}
