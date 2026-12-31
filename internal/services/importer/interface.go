package importer

import (
	"context"

	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
)

type Service interface {
	ExportData(ctx context.Context, pagination *importerv1.ExportPagination) (*importerv1.ExportData, error)
	ImportData(ctx context.Context, all *importerv1.ExportData, opts *importerv1.ImportOptions) (*importerv1.ImportResult, error)

	// ExportDataStream hands each exported page to emit as it is read.
	ExportDataStream(ctx context.Context, pagination *importerv1.ExportPagination, emit func(*importerv1.ExportData) error) error
	// ImportDataStream gathers the chunks next yields (io.EOF ends the stream)
	// and imports them like ImportData inside a single transaction.
	ImportDataStream(ctx context.Context, next func(context.Context) (*importerv1.ExportData, *importerv1.ImportOptions, error)) (*importerv1.ImportResult, error)

	ExportDataRaw(ctx context.Context, pagination *importerv1.ExportPagination) ([]byte, error)
	ImportDataRaw(ctx context.Context, raw []byte, opts *importerv1.ImportOptions) (*importerv1.ImportResult, error)
}
