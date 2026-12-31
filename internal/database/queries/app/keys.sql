-- name: InsertKey :one
INSERT INTO keys
(
    name,
    description,
    key_type,
    key_driver_type,
    public_key_data,
    public_key_hash,
    key_config_data,
    key_storage_config_id
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id;

-- name: SelectKey :one
SELECT * FROM keys WHERE id = $1;

-- name: SelectKeyByName :one
SELECT * FROM keys WHERE name = $1;

-- name: SelectKeysByPublicKeyHash :many
SELECT * FROM keys WHERE public_key_hash = $1;

-- name: SelectKeysByKeyLocation :many
SELECT * FROM keys WHERE key_driver_type = $1;

-- name: DeleteKey :exec
DELETE FROM keys WHERE id = $1;

-- name: DeleteKeyByConfigId :exec
DELETE FROM keys WHERE key_storage_config_id = $1;

-- name: MassInsertKeyBatch :copyfrom
INSERT INTO keys
(
    id,
    created_at,

    name,
    description,
    key_type,
    key_driver_type,
    public_key_data,
    public_key_hash,
    key_config_data,
    key_storage_config_id
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);
