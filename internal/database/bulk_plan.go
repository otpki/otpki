package database

import (
	"fmt"
	"slices"
	"strings"
)

// CopyFormat selects the pg wire export format.
type CopyFormat string

const (
	CopyBinary CopyFormat = "binary"
	CopyCSV    CopyFormat = "csv"
)

// COPY never accepts a tenant-controlled SQL query or a destination filename
// the caller must select a known table and columns to target safely
type bulkPlan struct {
	target  string
	columns string
	names   []string
}

func (p bulkPlan) createStagingTable(name string) string {
	return "CREATE TEMP TABLE " + quoteIdentifier(name) + " ON COMMIT DROP AS SELECT " + p.columns + " FROM " + p.target + " WITH NO DATA"
}

func (p bulkPlan) insertFromStagingTable(name string) string {
	return "insert into " + p.target + " (tenant_id," + p.columns + ") SELECT $1::uuid," + p.columns + " FROM pg_temp." + quoteIdentifier(name)
}

func (p bulkPlan) exportSQL(tenant string, format CopyFormat) (string, error) {
	tenant = "'" + strings.ReplaceAll(tenant, "'", "''") + "'"
	option := "FORMAT binary"
	switch format {
	case "", CopyBinary:
	case CopyCSV:
		option = "FORMAT csv, HEADER true"
	default:
		return "", fmt.Errorf("unsupported COPY export format %q", format)
	}
	return "COPY (SELECT " + p.columns + " FROM " + p.target + " WHERE tenant_id=" + tenant + "::uuid) TO STDOUT (" + option + ")", nil
}

func planBulk(schema string, table, columns, allowed []string) (bulkPlan, error) {
	if !validIdentifier(schema) || len(table) < 1 || len(table) > 2 || len(columns) == 0 || len(columns) > 1600 {
		return bulkPlan{}, fmt.Errorf("invalid COPY table or column list")
	}
	name := table[len(table)-1]
	if len(table) == 2 && table[0] != schema {
		return bulkPlan{}, fmt.Errorf("COPY must use the configured schema")
	}
	found := slices.Contains(allowed, name)
	if !found {
		return bulkPlan{}, fmt.Errorf("COPY target table is not a tenant-owned table")
	}
	seen := make(map[string]bool, len(columns))
	quoted := make([]string, len(columns))
	for i, col := range columns {
		if !validIdentifier(col) || seen[col] {
			return bulkPlan{}, fmt.Errorf("invalid or duplicate COPY column")
		}
		if col == "tenant_id" {
			return bulkPlan{}, fmt.Errorf("COPY cannot target the tenant_id column")
		}
		seen[col] = true
		quoted[i] = quoteIdentifier(col)
	}
	return bulkPlan{target: quoteIdentifier(schema) + "." + quoteIdentifier(name), columns: strings.Join(quoted, ","), names: slices.Clone(columns)}, nil
}
