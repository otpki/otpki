package importer

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	authv1 "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// fakePager emulates a paginated store: rows are identified by index and the
// page token encodes the next offset, like the paginate package's cursor.
type fakePager struct {
	rows int
	// emitTokens controls whether next_page_token is produced for token
	// pagination requests; when false the pager behaves like a store that does
	// not support token pagination.
	emitTokens bool
	// stopTokenAfter, when > 0, stops emitting tokens after that many token
	// responses to exercise the mid-stream offset fallback.
	stopTokenAfter int
	// mutateRequest emulates stores that decorate the request with filters.
	mutateRequest bool
	tokensEmitted int

	calls []*queryv1.PaginationRequest
}

func (f *fakePager) page(_ context.Context, q *queryv1.PaginationRequest) ([]*authv1.Role, *queryv1.PaginationResponse, error) {
	f.calls = append(f.calls, proto.CloneOf(q))
	if f.mutateRequest {
		q.Filters = append(q.Filters, &queryv1.Filter{Column: "system_role"})
	}

	start := int(q.Skip)
	if q.PageToken != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(q.PageToken, "tok:"))
		if err != nil {
			return nil, nil, err
		}
		start = n
	}
	end := min(start+int(q.PageSize), f.rows)

	out := make([]*authv1.Role, 0, end-start)
	for i := start; i < end; i++ {
		out = append(out, &authv1.Role{Id: fmt.Sprintf("%08d", i)})
	}

	meta := &queryv1.PaginationResponse{
		PageSize:   q.PageSize,
		Skip:       q.Skip,
		TotalCount: int64(f.rows),
		HasMore:    end < f.rows,
	}
	if q.WithTokenPagination && meta.HasMore && f.emitTokens &&
		(f.stopTokenAfter == 0 || f.tokensEmitted < f.stopTokenAfter) {
		meta.NextPageToken = fmt.Sprintf("tok:%d", end)
		f.tokensEmitted++
	}
	return out, meta, nil
}

func TestQueryPageForExport(t *testing.T) {
	t.Parallel()

	t.Run("empty when not all and no query", func(t *testing.T) {
		pager := &fakePager{rows: 10, emitTokens: true}
		data, err := QueryPageForExport(context.Background(), nil, false, pager.page)
		require.NoError(t, err)
		require.Empty(t, data)
		require.Empty(t, pager.calls)
	})

	t.Run("single page when bounded", func(t *testing.T) {
		pager := &fakePager{rows: 1200, emitTokens: true}
		data, err := QueryPageForExport(context.Background(),
			&queryv1.PaginationRequest{PageSize: 50}, false, pager.page)
		require.NoError(t, err)
		require.Len(t, data, 50)
		require.Len(t, pager.calls, 1)
	})

	t.Run("all rows via token pagination", func(t *testing.T) {
		pager := &fakePager{rows: 1200, emitTokens: true}
		data, err := QueryPageForExport(context.Background(), nil, true, pager.page)
		require.NoError(t, err)
		require.Len(t, data, 1200)

		// 3 pages of 500/500/200
		require.Len(t, pager.calls, 3)
		for i, call := range pager.calls {
			require.True(t, call.WithTokenPagination)
			require.True(t, call.WithoutCount)
			require.Zero(t, call.Skip)
			if i == 0 {
				require.Empty(t, call.PageToken)
			} else {
				require.Equal(t, fmt.Sprintf("tok:%d", i*500), call.PageToken)
			}
		}
	})

	t.Run("falls back to offset when store has no token support", func(t *testing.T) {
		pager := &fakePager{rows: 1100, emitTokens: false}
		data, err := QueryPageForExport(context.Background(), nil, true, pager.page)
		require.NoError(t, err)
		require.Len(t, data, 1100)

		require.Len(t, pager.calls, 3)
		require.Equal(t, int64(0), pager.calls[0].Skip)
		require.True(t, pager.calls[0].WithTokenPagination)
		// offset resumes after all rows already returned
		require.False(t, pager.calls[1].WithTokenPagination)
		require.Equal(t, int64(500), pager.calls[1].Skip)
		require.Equal(t, int64(1000), pager.calls[2].Skip)
	})

	t.Run("falls back to offset when tokens stop mid-export", func(t *testing.T) {
		pager := &fakePager{rows: 1300, emitTokens: true, stopTokenAfter: 1}
		data, err := QueryPageForExport(context.Background(), nil, true, pager.page)
		require.NoError(t, err)
		require.Len(t, data, 1300)

		require.Len(t, pager.calls, 3)
		require.Equal(t, "tok:500", pager.calls[1].PageToken)
		require.False(t, pager.calls[2].WithTokenPagination)
		require.Equal(t, int64(1000), pager.calls[2].Skip) // offset resumes at 1000 for the last 300
	})

	t.Run("request mutations do not accumulate across pages", func(t *testing.T) {
		pager := &fakePager{rows: 1100, emitTokens: true, mutateRequest: true}
		query := &queryv1.PaginationRequest{}
		data, err := QueryPageForExport(context.Background(), query, false, pager.page)
		require.NoError(t, err)
		require.Len(t, data, 1100)

		// every call arrived without the previous call's mutation, and the
		// original request object was never mutated
		for _, call := range pager.calls {
			require.Empty(t, call.Filters)
		}
		require.Empty(t, query.Filters)
	})

	t.Run("caller page token resumes the export", func(t *testing.T) {
		pager := &fakePager{rows: 700, emitTokens: true}
		data, err := QueryPageForExport(context.Background(),
			&queryv1.PaginationRequest{PageToken: "tok:200"}, true, pager.page)
		require.NoError(t, err)
		require.Len(t, data, 500)
		require.Equal(t, "00000200", data[0].GetId())
		require.Equal(t, "tok:200", pager.calls[0].PageToken)
	})
}

func TestMergeExportData(t *testing.T) {
	t.Parallel()

	dst := &importerv1.ExportData{
		Roles: []*authv1.Role{{Id: "a"}},
	}
	src := &importerv1.ExportData{
		Roles:       []*authv1.Role{{Id: "b"}, {Id: "c"}},
		Permissions: []*authv1.Permission{{Id: "p"}},
	}
	moved := src.Roles[0]
	MergeExportData(dst, src)

	require.Equal(t, []string{"a", "b", "c"},
		[]string{dst.Roles[0].GetId(), dst.Roles[1].GetId(), dst.Roles[2].GetId()})
	require.Len(t, dst.GetPermissions(), 1)
	require.Equal(t, "p", dst.GetPermissions()[0].GetId())

	// src is consumed, elements are moved into dst rather than copied
	require.Empty(t, src.GetRoles())
	require.Empty(t, src.GetPermissions())
	require.Same(t, moved, dst.Roles[1])
}
