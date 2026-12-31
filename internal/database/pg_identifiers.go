package database

import "strings"

func quoteIdentifier(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

func validIdentifier(s string) bool {
	return s != "" && len(s) <= 63 && !strings.ContainsRune(s, 0)
}

// pg_temp must be explicit and last. leaving it out puts temporary relations
// ahead of permanent tables, which can accidentally shadow an application table.
func scopedSearchPath(schema string) string {
	return "pg_catalog," + quoteIdentifier(schema) + ",pg_temp"
}
