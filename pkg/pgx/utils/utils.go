package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/otpki/otpki-pkg/log"
	"github.com/samber/oops"
	"golang.org/x/exp/constraints"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func InitPG(ctx context.Context, conf *pgxpool.Config, logger log.Logger) (*pgxpool.Pool, error) {
	logger.Debug().Msgf("PostgreSQL Conn String: %s", conf.ConnString())

	// Try to connect w/ retries for PG (Might fail the first check if starting pg + otpki in parallel)
	maxRetries := 5
	retryDelay := 5 * time.Second
	for i := range maxRetries {
		pool, err := pgxpool.NewWithConfig(ctx, conf)
		if err == nil {
			err = pool.Ping(ctx)
			if err == nil {
				logger.Info().Msg("Successfully connected to the database!")
				return pool, nil
			}
			pool.Close()
		}

		if i == maxRetries {
			logger.Error().Msgf("Failed to connect to the database after %d attempts: %v", maxRetries, err)
			return nil, oops.Errorf("failed to connect to database: %w", err)
		}

		// Wait before retrying.
		logger.Warn().Msgf("Failed to connect to the database. Retrying in %v...", retryDelay)

		time.Sleep(retryDelay)
	}

	return nil, oops.Errorf("unable to connect to pg-db")
}

func CurrentSchema(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	var schema string

	err := pool.QueryRow(ctx, `select current_schema()`).Scan(&schema)
	if err != nil {
		return "", err
	}

	return schema, nil
}

func BuildConditionalFieldMask(
	mask *fieldmaskpb.FieldMask,
	existingJSON []byte,
	conditionalFields []string,
	submask ...string,
) ([]byte, error) {
	// parse existing JSON
	var existingPaths []string
	if len(existingJSON) > 0 {
		if err := json.Unmarshal(existingJSON, &existingPaths); err != nil {
			return nil, fmt.Errorf("failed to parse existing field mask JSON: %w", err)
		}
	}

	// if mask is nil, always append conditional fields
	if mask == nil {
		return appendFieldsToPaths(existingPaths, conditionalFields)
	}

	// if mask is empty (len 0), return existing JSON
	if len(mask.Paths) == 0 {
		return existingJSON, nil
	}

	// get submask if provided
	var submaskPath string
	if len(submask) > 0 {
		submaskPath = submask[0]
	}

	// create a set of paths from the protobuf FieldMask
	maskPaths := make(map[string]bool)
	for _, path := range mask.Paths {
		// apply submask filtering if specified
		if submaskPath != "" {
			if after, ok := strings.CutPrefix(path, submaskPath+"."); ok {
				// remove the submask prefix
				path = after
				maskPaths[path] = true
			}
		} else {
			maskPaths[path] = true
		}
	}

	// add conditional fields that exist in the mask
	var fieldsToAdd []string
	for _, field := range conditionalFields {
		if maskPaths[field] {
			fieldsToAdd = append(fieldsToAdd, field)
		}
	}

	return appendFieldsToPaths(existingPaths, fieldsToAdd)
}

// appendFieldsToPaths helper function to avoid code duplication
func appendFieldsToPaths(existingPaths, fieldsToAdd []string) ([]byte, error) {
	// create a map for deduplication
	existingFields := make(map[string]bool)
	for _, path := range existingPaths {
		existingFields[path] = true
	}

	// add new fields that don't already exist
	for _, field := range fieldsToAdd {
		if !existingFields[field] {
			existingPaths = append(existingPaths, field)
			existingFields[field] = true
		}
	}

	// marshal back to JSON
	result, err := json.Marshal(existingPaths)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal field mask JSON: %w", err)
	}

	return result, nil
}

func PGXInt4[T constraints.Integer](in *T) pgtype.Int4 {
	i4 := pgtype.Int4{}
	if in != nil {
		i4.Int32 = int32(*in)
		i4.Valid = true
	}
	return i4
}

func PGXInt8[T constraints.Integer](in *T) pgtype.Int8 {
	i8 := pgtype.Int8{}
	if in != nil {
		i8.Int64 = int64(*in)
		i8.Valid = true
	}
	return i8
}

func PGXText(in *string) pgtype.Text {
	t := pgtype.Text{}
	if in != nil {
		t.String = *in
		t.Valid = true
	}
	return t
}

func PGXBool(in *bool) pgtype.Bool {
	b := pgtype.Bool{}
	if in != nil {
		b.Bool = *in
		b.Valid = true
	}
	return b
}

func PGXUUID(in uuid.UUID) uuid.NullUUID {
	if in == uuid.Nil {
		return uuid.NullUUID{}
	}
	return uuid.NullUUID{UUID: in, Valid: true}
}

func PGXTimestamptz(in *time.Time) pgtype.Timestamptz {
	t := pgtype.Timestamptz{}
	if in != nil {
		t.Time = *in
		t.Valid = true
	}
	return t
}

func Int4Ptr[T constraints.Integer](in pgtype.Int4) *T {
	if !in.Valid {
		return nil
	}
	return new(T(in.Int32))
}

func Int8Ptr[T constraints.Integer](in pgtype.Int8) *T {
	if !in.Valid {
		return nil
	}
	return new(T(in.Int64))
}

func TextPtr(in pgtype.Text) *string {
	if !in.Valid {
		return nil
	}
	return new(in.String)
}

func BoolPtr(in pgtype.Bool) *bool {
	if !in.Valid {
		return nil
	}
	return new(in.Bool)
}

func TimestamptzPtr(in pgtype.Timestamptz) *time.Time {
	if !in.Valid {
		return nil
	}
	return new(in.Time)
}

func ConvertSlice[T, U constraints.Integer](input []T) []U {
	res := make([]U, len(input))
	for i, v := range input {
		res[i] = U(v)
	}
	return res
}

// AnySliceToSlice converts v into a []T if v is either:
//   - []any, where each element is asserted as T
//   - []T, returned as-is
//
// non-matching items become zero values of T.
func AnySliceToSlice[T any](v any) []T {
	if v == nil {
		return nil
	}

	// Already []T
	if arr, ok := v.([]T); ok {
		return arr
	}

	// []any -> []T
	if arr, ok := v.([]any); ok {
		result := make([]T, len(arr))
		for i, val := range arr {
			if t, ok := val.(T); ok {
				result[i] = t
			}
		}
		return result
	}

	return nil
}

// From: https://github.com/jackc/pgtype/blob/master/numeric.go#L398
func PGXNumericToBigInt(num pgtype.Numeric) (*big.Int, error) {
	if !num.Valid {
		return nil, nil // Col may be nullable
	}
	if num.Exp == 0 {
		return num.Int, nil
	}

	result := &big.Int{}
	result.Set(num.Int)
	if num.Exp > 0 {
		mul := &big.Int{}
		mul.Exp(big.NewInt(10), big.NewInt(int64(num.Exp)), nil)
		result.Mul(result, mul)
		return result, nil
	}

	div := &big.Int{}
	div.Exp(big.NewInt(10), big.NewInt(int64(-num.Exp)), nil)
	remainder := &big.Int{}
	result.DivMod(result, div, remainder)
	if remainder.Sign() != 0 {
		return nil, fmt.Errorf("cannot convert %v to integer", num)
	}
	return result, nil
}

func BigIntToPGXNumeric(bInt *big.Int) pgtype.Numeric {
	if bInt == nil {
		return pgtype.Numeric{}
	}
	return pgtype.Numeric{Int: bInt, Valid: true}
}

func BigIntToBytes(bInt *big.Int) []byte {
	if bInt == nil {
		return nil
	}
	return bInt.Bytes()
}
