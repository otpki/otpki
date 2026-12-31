package api

import (
	"errors"
	"math"
	"testing"

	"connectrpc.com/connect/v2"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	coreimporterv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/public/importer/v1"
	"github.com/otpki/otpki/gen/otpki/public/importer/v1/importerv1connect"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestExportStreamChunkSizeRange(t *testing.T) {
	for _, tc := range []struct {
		input uint64
		want  int
	}{
		{0, defaultExportStreamChunkSize}, {1, 1}, {math.MaxInt, math.MaxInt},
	} {
		size, err := exportStreamChunkSize(tc.input)
		require.NoError(t, err)
		require.Equal(t, tc.want, size)
	}
	for _, size := range []uint64{uint64(math.MaxInt) + 1, math.MaxUint64} {
		got, err := exportStreamChunkSize(size)
		require.Error(t, err)
		require.Zero(t, got)
	}
}

func TestExportStreamsRejectOverflowBeforeReadingOrSending(t *testing.T) {
	handler := NewServiceHandler(nil)
	for _, size := range []uint64{uint64(math.MaxInt) + 1, math.MaxUint64} {
		// The nil service and zero stream would panic if validation occurred too late.
		err := handler.ExportDataStream(t.Context(), &importerv1.ExportDataStreamRequest{ChunkSize: size}, importerv1connect.ImporterServiceExportDataStreamServerStream{})
		require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
		err = handler.ExportDataRawStream(t.Context(), &importerv1.ExportDataRawStreamRequest{ChunkSize: size}, importerv1connect.ImporterServiceExportDataRawStreamServerStream{})
		require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
	}
}

func TestSendExportDataChunksPreservesRecords(t *testing.T) {
	data := &coreimporterv1.ExportData{Certificates: []*certificatePB.Certificate{{Id: "a"}, {Id: "b"}, {Id: "c"}}}
	recordSize := proto.Size(&coreimporterv1.ExportData{Certificates: data.Certificates[:1]})
	for _, tc := range []struct {
		name   string
		size   int
		chunks int
	}{
		{"exact record", recordSize, 3},
		{"two records", 2 * recordSize, 2},
		{"oversized single record", 1, 3},
		{"maximum chunk", math.MaxInt, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var chunks []*coreimporterv1.ExportData
			err := sendExportDataChunks(data, tc.size, func(chunk *coreimporterv1.ExportData) error {
				chunks = append(chunks, chunk)
				return nil
			})
			require.NoError(t, err)
			require.Len(t, chunks, tc.chunks)
			var records []*certificatePB.Certificate
			for _, chunk := range chunks {
				records = append(records, chunk.Certificates...)
			}
			require.Equal(t, data.Certificates, records)
		})
	}
}

func TestSendExportDataChunksEmptyAndSendError(t *testing.T) {
	for _, data := range []*coreimporterv1.ExportData{nil, {}} {
		calls := 0
		err := sendExportDataChunks(data, 1, func(chunk *coreimporterv1.ExportData) error {
			calls++
			require.Zero(t, proto.Size(chunk))
			return nil
		})
		require.NoError(t, err)
		require.Equal(t, 1, calls)
	}
	sendErr := errors.New("stream closed")
	calls := 0
	err := sendExportDataChunks(&coreimporterv1.ExportData{Certificates: []*certificatePB.Certificate{{Id: "a"}, {Id: "b"}}}, 1, func(*coreimporterv1.ExportData) error {
		calls++
		return sendErr
	})
	require.ErrorIs(t, err, sendErr)
	require.Equal(t, 1, calls)
}
