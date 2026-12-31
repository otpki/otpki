package database

import (
	"context"
	"fmt"
	"slices"
	"sort"

	sqlDB "github.com/otpki/otpki/internal/database/db"
)

// RegionalMetadataTables returns metadata tables in bootstrap lock order.
func RegionalMetadataTables() []string {
	return []string{
		"otpki_runtime",
		"otpki_installations",
	}
}

// DiscoverTenantTables reads the PG catalog to find all tables in a schema that are "tenant" tables.
// tables missing tenant ownership fail rather than being silently ignored.
func DiscoverTenantTables(ctx context.Context, q sqlDB.DBTX, schema string) ([]string, error) {
	if !validIdentifier(schema) {
		return nil, fmt.Errorf("invalid schema name %q for tenant discovery", schema)
	}
	rows, err := sqlDB.New(q).ReadTenantCatalog(ctx, schema)
	if err != nil {
		return nil, fmt.Errorf("discover tenant tables in %q: %w", schema, err)
	}
	tables := make([]string, 0)
	metadata := RegionalMetadataTables()
	for _, row := range rows {
		name := row.TableName
		if name == "" || name == "atlas_schema_revisions" || slices.Contains(metadata, name) {
			continue
		}
		if !row.HasTenant {
			return nil, fmt.Errorf("unclassified application table %q.%q: tenant_id is required", schema, name)
		}
		if !row.TenantUuidNotNull {
			return nil, fmt.Errorf("tenant table %q.%q: tenant_id must be a non-null UUID", schema, name)
		}
		if row.HasInstallation {
			return nil, fmt.Errorf("tenant table %q.%q: installation_id belongs in routing metadata, not domain rows", schema, name)
		}
		tables = append(tables, name)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("schema %q does not exist", schema)
	}
	if len(tables) == 0 {
		return nil, fmt.Errorf("schema %q has no tenant tables", schema)
	}
	sort.Strings(tables)
	return tables, nil
}
