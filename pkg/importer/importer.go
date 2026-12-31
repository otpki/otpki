package importer

import (
	"context"
	"fmt"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/otpki/otpki-pkg/oopsie"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	"google.golang.org/protobuf/proto"

	"github.com/otpki/otpki/internal/database/db"
)

type ImportContext struct {
	Strategy importerv1.ConflictStrategy
	DryRun   bool
}

type Func func(context.Context, *importerv1.ExportData, *ImportContext) (*importerv1.ModelImportResult, error)

// ExporterFunc produces export data by calling emit once per page (with a
// message that has only that exporter's field populated), which lets callers
// stream pages out instead of materializing the whole export first.
type ExporterFunc func(ctx context.Context, emit func(*importerv1.ExportData) error, ep *importerv1.ExportPagination, all bool) error

type KeyColumn[T proto.Message] struct {
	Column    string
	ColPgType string // pg type cast string
	Accessor  func(T) string
}

type Spec[T proto.Message] struct {
	Table  string
	Key    []KeyColumn[T]
	Import func(context.Context, []T, bool) (int64, error)
	Data   func(*importerv1.ExportData) []T
	Child  bool
}

func Importer[T proto.Message](spec Spec[T]) Func {
	return func(ctx context.Context, ed *importerv1.ExportData, ic *ImportContext) (*importerv1.ModelImportResult, error) {
		records := spec.Data(ed)
		if len(records) == 0 {
			return nil, nil
		}

		strategy := importerv1.ConflictStrategy_CONFLICT_STRATEGY_ERROR
		if ic != nil && ic.Strategy != importerv1.ConflictStrategy_CONFLICT_STRATEGY_UNSPECIFIED {
			strategy = ic.Strategy
		}
		dryRun := ic != nil && ic.DryRun

		toInsert := records
		var skipped, replaced, deleted int64
		if spec.Table != "" && len(spec.Key) > 0 {
			tx, ok := db.TxFromContext(ctx)
			if !ok {
				return nil, oopsie.Errorf(ctx, "importer %q: no transaction in context", spec.Table)
			}
			cols := make([]string, len(spec.Key))
			colTypes := make([]string, len(spec.Key))
			for i, kc := range spec.Key {
				cols[i] = kc.Column
				if kc.ColPgType == "" {
					kc.ColPgType = "uuid" // default if unspecified
				}
				colTypes[i] = kc.ColPgType
			}
			keys := make([][]string, len(records))
			for i, r := range records {
				tuple := make([]string, len(spec.Key))
				for j, kc := range spec.Key {
					tuple[j] = kc.Accessor(r)
				}
				keys[i] = tuple
			}
			var existing map[string]struct{}
			if strategy != importerv1.ConflictStrategy_CONFLICT_STRATEGY_ERROR {
				var err error
				existing, err = selectExisting(ctx, tx, spec.Table, cols, colTypes, keys)
				if err != nil {
					return nil, oopsie.Errorf(ctx, "importer %q: detecting conflicts: %w", spec.Table, err)
				}
			}

			switch strategy {
			case importerv1.ConflictStrategy_CONFLICT_STRATEGY_SKIP:
				kept := make([]T, 0, len(records))
				for i, r := range records {
					if _, clash := existing[keyOf(keys[i])]; clash {
						skipped++
						continue
					}
					kept = append(kept, r)
				}
				toInsert = kept
			case importerv1.ConflictStrategy_CONFLICT_STRATEGY_UPSERT:
				delKeys := make([][]string, 0, len(existing))
				for i := range records {
					if _, clash := existing[keyOf(keys[i])]; clash {
						delKeys = append(delKeys, keys[i])
					}
				}
				n, err := deleteKeys(ctx, tx, spec.Table, cols, colTypes, delKeys)
				if err != nil {
					return nil, oopsie.Errorf(ctx, "importer %q: replacing conflicting rows: %w", spec.Table, err)
				}
				replaced = int64(len(delKeys))
				deleted = n
			}
		}

		var inserted int64
		if len(toInsert) > 0 {
			n, err := spec.Import(ctx, toInsert, dryRun)
			if err != nil {
				return nil, oopsie.Wrapf(ctx, err, "importer %q: inserting records", spec.Table)
			}
			inserted = n
		}

		res := &importerv1.ModelImportResult{Model: spec.Table}
		res.Inserted, res.Skipped, res.Replaced, res.Deleted = inserted, skipped, replaced, deleted
		if spec.Child {
			if inserted > 0 || skipped > 0 || replaced > 0 || deleted > 0 {
				res.Messages = append(res.Messages,
					fmt.Sprintf("%s: inserted=%d skipped=%d replaced=%d deleted=%d", spec.Table, inserted, skipped, replaced, deleted))
			}
			return res, nil
		}
		if replaced > 0 || deleted > 0 {
			res.Messages = append(res.Messages, "upsert replaced existing rows; dependent rows were removed by cascade")
		}
		return res, nil
	}
}

func Exporter[T proto.Message](
	queryPageFn func(context.Context, *queryv1.PaginationRequest) ([]T, *queryv1.PaginationResponse, error),
	addToExportMsgFn func(*importerv1.ExportData, []T),
	getPaginationQuery func(*importerv1.ExportPagination) *queryv1.PaginationRequest,
) ExporterFunc {
	return func(ctx context.Context, emit func(*importerv1.ExportData) error, ep *importerv1.ExportPagination, all bool) error {
		return QueryPagesForExport(ctx, getPaginationQuery(ep), all, queryPageFn, func(page []T) error {
			msg := &importerv1.ExportData{}
			addToExportMsgFn(msg, page)
			return emit(msg)
		})
	}
}

func QueryPageForExport[T proto.Message](
	ctx context.Context, query *queryv1.PaginationRequest, all bool,
	queryPageFn func(context.Context, *queryv1.PaginationRequest) ([]T, *queryv1.PaginationResponse, error),
) ([]T, error) {
	var data []T
	err := QueryPagesForExport(ctx, query, all, queryPageFn, func(page []T) error {
		data = append(data, page...)
		return nil
	})
	if data == nil {
		data = []T{}
	}
	return data, err
}

// QueryPagesForExport calls yield once per page of results, so large exports
// can be streamed out without materializing every record at once.
func QueryPagesForExport[T proto.Message](
	ctx context.Context, query *queryv1.PaginationRequest, all bool,
	queryPageFn func(context.Context, *queryv1.PaginationRequest) ([]T, *queryv1.PaginationResponse, error),
	yield func([]T) error,
) error {
	if query == nil {
		if !all {
			return nil // Empty case
		}
		query = &queryv1.PaginationRequest{}
	}

	boundless := all || query.PageSize == 0
	if boundless {
		query.PageSize = 500
		// Page through the results with cursor tokens instead of OFFSET so each
		// page resumes where the previous one ended rather than re-scanning and
		// discarding an ever-growing prefix. The row count is never needed, so
		// skip the COUNT(*) that would otherwise run once per page. Skip only
		// makes sense for a single-page export, a keyset cursor already encodes
		// the resume position.
		query.WithTokenPagination = true
		query.WithoutCount = true
		query.Skip = 0
	}

	// Each page request is cloned so stores that decorate the request (e.g.
	// appending filters) don't accumulate mutations across pages, which would
	// also invalidate the page token's request fingerprint.
	data, meta, err := queryPageFn(ctx, proto.CloneOf(query))
	if err != nil {
		return err
	}
	if len(data) > 0 {
		if err := yield(data); err != nil {
			return err
		}
	}
	if !boundless {
		return nil
	}

	total := int64(len(data))
	token := meta.GetNextPageToken()
	for meta.GetHasMore() {
		pageQuery := proto.CloneOf(query)
		if token != "" {
			pageQuery.PageToken = token
		} else {
			// the store did not produce a usable cursor, resume by offset
			// instead. The row order is identical, so OFFSET <rows seen>
			// continues exactly where the last page left off.
			pageQuery.PageToken = ""
			pageQuery.WithTokenPagination = false
			pageQuery.Skip = total
		}

		var pageData []T
		pageData, meta, err = queryPageFn(ctx, pageQuery)
		if err != nil {
			return err
		}
		if len(pageData) == 0 {
			break // no progress can be made, avoids spinning on a bad HasMore
		}
		total += int64(len(pageData))
		if err := yield(pageData); err != nil {
			return err
		}

		next := meta.GetNextPageToken()
		if next == token {
			token = "" // no usable cursor, fall back to offset for the remaining pages
		} else {
			token = next
		}
	}
	return nil
}

// MergeExportData appends the populated repeated fields of src onto dst by
// moving the elements rather than deep-copying them the way proto.Merge does.
// src is consumed and must not be used afterwards.
func MergeExportData(dst, src *importerv1.ExportData) {
	dstMsg := dst.ProtoReflect()
	srcMsg := src.ProtoReflect()
	fields := dstMsg.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		field := fields.Get(i)
		if !field.IsList() || !srcMsg.Has(field) {
			continue
		}

		srcList := srcMsg.Mutable(field).List()
		dstList := dstMsg.Mutable(field).List()
		for j := 0; j < srcList.Len(); j++ {
			dstList.Append(srcList.Get(j))
		}
		srcList.Truncate(0)
	}
}
