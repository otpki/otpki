-- name: InsertEndEntityKeyRecoveryData :one
INSERT INTO end_entity_key_recovery_data (
    id,
    end_entity_id,
    certificate_id,
    key_type,
    key_data
) VALUES (
    sqlc.arg('id'),
    sqlc.arg('end_entity_id'),
    sqlc.narg('certificate_id'),
    sqlc.arg('key_type'),
    sqlc.arg('key_data')
) RETURNING id;

-- name: SelectEndEntityKeyRecoveryData :one
SELECT * FROM end_entity_key_recovery_data WHERE id = $1;

-- name: SelectEndEntityKeyRecoveryDataForUpdate :one
SELECT * FROM end_entity_key_recovery_data WHERE id = $1 FOR UPDATE;

-- name: SelectEndEntityKeyRecoveryDataByEndEntityID :many
SELECT * FROM end_entity_key_recovery_data
WHERE end_entity_id = $1
ORDER BY created_at DESC;

-- name: SelectLatestEndEntityKeyRecoveryData :one
SELECT * FROM end_entity_key_recovery_data
WHERE end_entity_id = $1
ORDER BY created_at DESC
LIMIT 1;

-- name: SelectEndEntityKeyRecoveryDataForExport :many
SELECT * FROM end_entity_key_recovery_data ORDER BY created_at;

-- name: DeleteEndEntityKeyRecoveryData :exec
DELETE FROM end_entity_key_recovery_data WHERE id = $1;

-- name: DeleteEndEntityKeyRecoveryDataByEndEntityID :exec
DELETE FROM end_entity_key_recovery_data WHERE end_entity_id = $1;

-- name: MassInsertEndEntityKeyRecoveryDataBatch :copyfrom
INSERT INTO end_entity_key_recovery_data (
    id,
    created_at,
    end_entity_id,
    certificate_id,
    key_type,
    key_data
) VALUES (
    $1, $2, $3, $4, $5, $6
);
