package api

import (
	"context"
	"errors"
	"io"
	"math"

	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
	coreimporterv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/public/importer/v1"
	"github.com/otpki/otpki/gen/otpki/public/importer/v1/importerv1connect"
	"github.com/otpki/otpki/internal/services/importer"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const defaultExportStreamChunkSize = 512 * 1024

type ServiceHandler struct {
	importerv1connect.UnimplementedImporterServiceHandler
	importerService importer.Service
}

func NewServiceHandler(importerSvc importer.Service) *ServiceHandler {
	return &ServiceHandler{importerService: importerSvc}
}

func (s *ServiceHandler) ExportData(ctx context.Context, req *importerv1.ExportDataRequest) (*importerv1.ExportDataResponse, error) {
	out, err := s.importerService.ExportData(ctx, req.GetExportPagination())
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	return &importerv1.ExportDataResponse{
		Data: out,
	}, nil
}

func (s *ServiceHandler) ImportData(ctx context.Context, req *importerv1.ImportDataRequest) (*importerv1.ImportDataResponse, error) {
	result, err := s.importerService.ImportData(ctx, req.GetData(), req.GetOptions())
	if err != nil {
		return nil, oopsie.ToPublicConnectError(err)
	}
	return &importerv1.ImportDataResponse{
		Result: result,
	}, nil
}

func (s *ServiceHandler) ExportDataRaw(ctx context.Context, req *importerv1.ExportDataRawRequest) (*importerv1.ExportDataRawResponse, error) {
	out, err := s.importerService.ExportDataRaw(ctx, req.GetExportPagination())
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	return &importerv1.ExportDataRawResponse{
		Data: out,
	}, nil
}

func (s *ServiceHandler) ImportDataRaw(ctx context.Context, req *importerv1.ImportDataRawRequest) (*importerv1.ImportDataRawResponse, error) {
	result, err := s.importerService.ImportDataRaw(ctx, req.GetData(), req.GetOptions())
	if err != nil {
		return nil, oopsie.ToPublicConnectError(err)
	}
	return &importerv1.ImportDataRawResponse{
		Result: result,
	}, nil
}

func (s *ServiceHandler) ExportDataStream(ctx context.Context, req *importerv1.ExportDataStreamRequest, stream importerv1connect.ImporterServiceExportDataStreamServerStream) error {
	chunkSize, err := exportStreamChunkSize(req.GetChunkSize())
	if err != nil {
		return connect.NewError(connect.CodeInvalidArgument, err.Error()).WithCause(err)
	}
	sent := false
	send := func(data *coreimporterv1.ExportData) error {
		sent = true
		if err := stream.Send(&importerv1.ExportDataStreamResponse{Data: data}); err != nil {
			return connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
		}
		return nil
	}
	emit := func(data *coreimporterv1.ExportData) error {
		return sendExportDataChunks(data, chunkSize, send)
	}
	if err := s.importerService.ExportDataStream(ctx, req.GetExportPagination(), emit); err != nil {
		return connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	if !sent {
		// an empty export still produces one (empty) stream message.
		return send(&coreimporterv1.ExportData{})
	}
	return nil
}

func (s *ServiceHandler) ExportDataRawStream(ctx context.Context, req *importerv1.ExportDataRawStreamRequest, stream importerv1connect.ImporterServiceExportDataRawStreamServerStream) error {
	chunkSize, err := exportStreamChunkSize(req.GetChunkSize())
	if err != nil {
		return connect.NewError(connect.CodeInvalidArgument, err.Error()).WithCause(err)
	}
	out, err := s.importerService.ExportDataRaw(ctx, req.GetExportPagination())
	if err != nil {
		return connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	for len(out) > 0 {
		n := min(len(out), chunkSize)
		if err := stream.Send(&importerv1.ExportDataRawStreamResponse{Data: out[:n]}); err != nil {
			return connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
		}
		out = out[n:]
	}
	return nil
}

func (s *ServiceHandler) ImportDataStream(ctx context.Context, stream importerv1connect.ImporterServiceImportDataStreamServerStream) (*importerv1.ImportDataStreamResponse, error) {
	next := func(context.Context) (*coreimporterv1.ExportData, *coreimporterv1.ImportOptions, error) {
		msg, err := stream.Receive()
		if err != nil {
			return nil, nil, err
		}
		return msg.GetData(), msg.GetOptions(), nil
	}
	result, err := s.importerService.ImportDataStream(ctx, next)
	if err != nil {
		return nil, oopsie.ToPublicConnectError(err)
	}
	return &importerv1.ImportDataStreamResponse{Result: result}, nil
}

func (s *ServiceHandler) ImportDataRawStream(ctx context.Context, stream importerv1connect.ImporterServiceImportDataRawStreamServerStream) (*importerv1.ImportDataRawStreamResponse, error) {
	var data []byte
	var opts *coreimporterv1.ImportOptions
	for {
		msg2, err := stream.Receive()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
		}
		msg := msg2
		data = append(data, msg.GetData()...)
		if msg.GetOptions() != nil {
			opts = msg.GetOptions()
		}
	}

	result, err := s.importerService.ImportDataRaw(ctx, data, opts)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	return &importerv1.ImportDataRawStreamResponse{Result: result}, nil
}

func exportStreamChunkSize(chunkSize uint64) (int, error) {
	if chunkSize == 0 {
		return defaultExportStreamChunkSize, nil
	}
	if chunkSize > math.MaxInt {
		return 0, errors.New("export chunk size exceeds the supported integer range")
	}
	return int(chunkSize), nil
}

func sendExportDataChunks(data *coreimporterv1.ExportData, chunkSize int, send func(*coreimporterv1.ExportData) error) error {
	if data == nil {
		return send(&coreimporterv1.ExportData{})
	}

	src := data.ProtoReflect()
	fields := src.Descriptor().Fields()
	current := &coreimporterv1.ExportData{}
	currentRecords := 0
	currentSize := 0

	for i := 0; i < fields.Len(); i++ {
		field := fields.Get(i)
		if !field.IsList() {
			continue
		}

		list := src.Get(field).List()
		for j := 0; j < list.Len(); j++ {
			elem := list.Get(j)
			// get the "wire" size of an elem. it is field tag + length
			// prefix + payload. computing it directly avoids an alloc per record
			var elemSize int
			if field.Message() != nil {
				payload := proto.Size(elem.Message().Interface())
				if payload < 0 {
					return errors.New("export record size exceeds the supported integer range")
				}
				overhead := protowire.SizeTag(field.Number()) + protowire.SizeVarint(uint64(payload))
				if payload > math.MaxInt-overhead {
					return errors.New("export record size exceeds the supported integer range")
				}
				elemSize = overhead + payload
			} else {
				scratch := &coreimporterv1.ExportData{}
				scratch.ProtoReflect().Mutable(field).List().Append(elem)
				elemSize = proto.Size(scratch)
			}

			if currentRecords > 0 && elemSize > chunkSize-currentSize {
				if err := send(current); err != nil {
					return err
				}
				current = &coreimporterv1.ExportData{}
				currentRecords = 0
				currentSize = 0
			}

			current.ProtoReflect().Mutable(field).List().Append(elem)
			currentRecords++
			currentSize += elemSize
		}
	}

	if currentRecords == 0 {
		return send(&coreimporterv1.ExportData{})
	}
	return send(current)
}
