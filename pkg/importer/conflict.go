package importer

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Separates composite key components in set
const keySep = "\x1f"

// Renders a pk tuple into str
func keyOf(vals []string) string {
	return strings.Join(vals, keySep)
}

// Quotes a trusted SQL identifier
func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// Returns the set of rendered primary-key tuples
func selectExisting(ctx context.Context, tx pgx.Tx, table string, cols []string, colType []string, keys [][]string) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	if len(keys) == 0 {
		return out, nil
	}
	quoted, inputs, args := conflictKeyInputs(cols, colType, keys)
	textColumns := make([]string, len(quoted))
	for i, col := range quoted {
		textColumns[i] = col + "::text"
	}
	query := fmt.Sprintf("SELECT %s FROM %s WHERE (%s) IN (SELECT %s)",
		strings.Join(textColumns, ","), quoteIdent(table), strings.Join(quoted, ","), inputs)
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	row := make([]string, len(cols))
	scanArgs := make([]any, len(cols))
	for i := range row {
		scanArgs[i] = &row[i]
	}
	for rows.Next() {
		if err := rows.Scan(scanArgs...); err != nil {
			rows.Close()
			return nil, err
		}
		out[keyOf(row)] = struct{}{}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Removes the rows identified by keys from table and returns num deleted
func deleteKeys(ctx context.Context, tx pgx.Tx, table string, cols []string, colType []string, keys [][]string) (int64, error) {
	if len(keys) == 0 {
		return 0, nil
	}
	quoted, inputs, args := conflictKeyInputs(cols, colType, keys)
	query := fmt.Sprintf("DELETE FROM %s WHERE (%s) IN (SELECT %s)",
		quoteIdent(table), strings.Join(quoted, ","), inputs)
	tag, err := tx.Exec(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// Inputs are encoded as text arrays by pgx and cast to the indexed column
// types in PostgreSQL. Each column is unnested in the same order.
func conflictKeyInputs(cols, colTypes []string, keys [][]string) ([]string, string, []any) {
	quoted := make([]string, len(cols))
	inputs := make([]string, len(cols))
	args := make([]any, len(cols))
	for i, col := range cols {
		quoted[i] = quoteIdent(col)
		values := make([]string, len(keys))
		for j, key := range keys {
			values[j] = key[i]
		}
		args[i] = values
		inputs[i] = fmt.Sprintf("unnest($%d::text[])::%s", i+1, colTypes[i])
	}
	return quoted, strings.Join(inputs, ","), args
}
