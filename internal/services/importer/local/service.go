package local

import (
	"context"
	"errors"
	"io"

	"github.com/jackc/pgx/v5"
	"github.com/otpki/otpki-pkg/log"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	"github.com/samber/oops"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/database/db"
	importerPkg "github.com/otpki/otpki/pkg/importer"
)

type Service struct {
	db     database.Querier
	logger log.Logger

	exporters []importerPkg.ExporterFunc
	importers []importerPkg.Func
}

func NewService(db database.Querier, logger log.Logger, exporters []importerPkg.ExporterFunc,
	importers []importerPkg.Func,
) *Service {
	return &Service{
		db: db, logger: logger,
		exporters: exporters,
		importers: importers,
	}
}

func (s *Service) ExportData(ctx context.Context, query *importerv1.ExportPagination) (*importerv1.ExportData, error) {
	msg := &importerv1.ExportData{}
	err := s.exportData(ctx, query, func(d *importerv1.ExportData) error {
		importerPkg.MergeExportData(msg, d)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return msg, nil
}

// ExportDataStream runs the same export as ExportData but hands each page to
// emit as it is read instead of materializing the whole dataset first
func (s *Service) ExportDataStream(ctx context.Context, query *importerv1.ExportPagination, emit func(*importerv1.ExportData) error) error {
	return s.exportData(ctx, query, emit)
}

func (s *Service) exportData(ctx context.Context, query *importerv1.ExportPagination, emit func(*importerv1.ExportData) error) error {
	// Export all pages for all models if all pagination params are nil
	// Else: export only the results of models that have a non nil pagination query set
	var isAll bool
	if query == nil {
		query = &importerv1.ExportPagination{}
		isAll = true
	} else {
		isAll = isQueryAll(query)
	}

	// Export is read-only, use a repeatable-read, read-only transaction so all
	// pages of all models are read from a single consistent snapshot.
	tx, err := s.db.Conn().BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		return err
	}
	dbCtx := db.ContextWithTx(ctx, tx)
	for _, v := range s.exporters {
		if err := v(dbCtx, emit, query, isAll); err != nil {
			return oops.Join(err, tx.Rollback(dbCtx))
		}
	}
	return tx.Commit(dbCtx)
}

func (s *Service) ImportData(ctx context.Context, all *importerv1.ExportData, opts *importerv1.ImportOptions) (*importerv1.ImportResult, error) {
	return s.importData(ctx, all, opts)
}

// ImportDataStream gathers the chunks next yields (io.EOF ends the stream)
// into a single payload and then runs the same import as ImportData. The
// gather moves elements instead of deep copying them the way proto.Merge
// would, and it happens before the transaction starts so a slow upload does
// not hold a database connection open. Importing each chunk as it arrives is
// not safe, clients may split the payload anywhere, and non-deferrable
// foreign keys require every model to be inserted only after the models
// registered before it.
func (s *Service) ImportDataStream(ctx context.Context, next func(context.Context) (*importerv1.ExportData, *importerv1.ImportOptions, error)) (*importerv1.ImportResult, error) {
	all := &importerv1.ExportData{}
	var opts *importerv1.ImportOptions
	for {
		chunk, o, err := next(ctx)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if o != nil {
			opts = o
		}
		if chunk != nil {
			importerPkg.MergeExportData(all, chunk)
		}
	}
	return s.importData(ctx, all, opts)
}

func (s *Service) importData(ctx context.Context, all *importerv1.ExportData, opts *importerv1.ImportOptions) (*importerv1.ImportResult, error) {
	ic := &importerPkg.ImportContext{
		Strategy: opts.GetConflictStrategy(),
		DryRun:   opts.GetDryRun(),
	}

	// Use a read-committed read/write transaction
	tx, err := s.db.Conn().BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.ReadCommitted,
		AccessMode: pgx.ReadWrite,
	})
	if err != nil {
		return nil, err
	}
	dbCtx := db.ContextWithTx(ctx, tx)

	// Defer deferrable FK checks (e.g. certificate_authorities referencing itself)
	// until the end of the transaction, so parent/child rows can be inserted in any
	// order within the same import payload.
	if _, err := tx.Exec(dbCtx, "SET CONSTRAINTS ALL DEFERRED"); err != nil {
		return nil, oops.Join(err, tx.Rollback(dbCtx))
	}

	result := &importerv1.ImportResult{DryRun: ic.DryRun}
	merged := make(map[string]*importerv1.ModelImportResult)
	var order []string
	for _, v := range s.importers {
		res, err := v(dbCtx, all, ic)
		if err != nil {
			return nil, oops.Join(err, tx.Rollback(dbCtx))
		}
		if res == nil || res.GetModel() == "" {
			continue
		}
		m, ok := merged[res.GetModel()]
		if !ok {
			m = &importerv1.ModelImportResult{Model: res.GetModel()}
			merged[res.GetModel()] = m
			order = append(order, res.GetModel())
		}
		m.Inserted += res.GetInserted()
		m.Skipped += res.GetSkipped()
		m.Replaced += res.GetReplaced()
		m.Deleted += res.GetDeleted()
		m.Messages = append(m.Messages, res.GetMessages()...)
	}
	for _, k := range order {
		result.Models = append(result.Models, merged[k])
	}

	// Re-enable immediate constraint checking before committing (or rolling back a
	// dry run) so violations are reported and the transaction is not left with
	// unvalidated deferred constraints.
	if _, err := tx.Exec(dbCtx, "SET CONSTRAINTS ALL IMMEDIATE"); err != nil {
		return nil, oops.Join(err, tx.Rollback(dbCtx))
	}

	if ic.DryRun {
		if err := tx.Rollback(dbCtx); err != nil {
			return nil, err
		}
		return result, nil
	}
	if err := tx.Commit(dbCtx); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Service) ExportDataRaw(ctx context.Context, query *importerv1.ExportPagination) ([]byte, error) {
	all, err := s.ExportData(ctx, query)
	if err != nil {
		return nil, err
	}
	protoJSONMarshalOpts := protojson.MarshalOptions{UseProtoNames: true}
	return protoJSONMarshalOpts.Marshal(all)
}

func (s *Service) ImportDataRaw(ctx context.Context, raw []byte, opts *importerv1.ImportOptions) (*importerv1.ImportResult, error) {
	data := &importerv1.ExportData{}
	protoJSONUnmarshalOpts := protojson.UnmarshalOptions{DiscardUnknown: true}
	if err := protoJSONUnmarshalOpts.Unmarshal(raw, data); err != nil {
		return nil, err
	}
	return s.ImportData(ctx, data, opts)
}
