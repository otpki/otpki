-- name: InsertKeyStorageConfig :one
WITH inserted_key_config AS (
    INSERT INTO key_storage_configs
    (
        name,
        description,
        key_driver_type,
        config_data,
        plugin_data,
        enable_activation,
        auto_activation,
        auto_activation_code,
        verify_activation,
        activation_code_to_verify
    ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10
    ) RETURNING id
),
ins_crypto_key AS (
    INSERT INTO key_storage_config_crypto_keys (key_storage_config_id, crypto_key_id)
    SELECT inserted_key_config.id, sqlc.narg('crypto_key_id')::uuid
    FROM inserted_key_config WHERE sqlc.narg('crypto_key_id')::uuid IS NOT NULL
)
SELECT id FROM inserted_key_config;

-- name: SelectKeyStorageConfig :one
SELECT
    sqlc.embed(kc),
    kscck.crypto_key_id
FROM key_storage_configs kc
LEFT JOIN key_storage_config_crypto_keys kscck ON kc.id = kscck.key_storage_config_id
WHERE kc.id = $1;

-- name: SelectKeyStorageConfigForUpdate :one
SELECT
    sqlc.embed(kc),
    kscck.crypto_key_id
FROM key_storage_configs kc
LEFT JOIN key_storage_config_crypto_keys kscck ON kc.id = kscck.key_storage_config_id
WHERE kc.id = $1 FOR UPDATE OF kc;

-- name: SelectKeyStorageConfigByName :one
SELECT
    sqlc.embed(kc),
    kscck.crypto_key_id
FROM key_storage_configs kc
LEFT JOIN key_storage_config_crypto_keys kscck ON kc.id = kscck.key_storage_config_id
WHERE kc.name = $1;

-- name: SelectKeyStorageConfigs :many
SELECT
    sqlc.embed(kc),
    kscck.crypto_key_id
FROM key_storage_configs kc
LEFT JOIN key_storage_config_crypto_keys kscck ON kc.id = kscck.key_storage_config_id
WHERE kc.id = ANY($1::uuid[]);

-- name: UpdateKeyStorageConfig :one
UPDATE key_storage_configs
SET
    updated_at = NOW(),
    -- Basic Info
    name = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'name' THEN sqlc.narg(name) ELSE name END,
    description = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'description' THEN sqlc.narg(description) ELSE description END,
    config_data = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'config_data' THEN sqlc.narg(config_data) ELSE config_data END,
    plugin_data = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'plugin_data' THEN sqlc.narg(plugin_data) ELSE plugin_data END,
    -- crypto key id is specifically not updateable
    enable_activation = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'enable_activation' THEN sqlc.narg(enable_activation) ELSE enable_activation END,
    auto_activation = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'auto_activation' THEN sqlc.narg(auto_activation) ELSE auto_activation END,
    auto_activation_code = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'auto_activation_code' THEN sqlc.narg(auto_activation_code) ELSE auto_activation_code END,
    verify_activation = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'verify_activation' THEN sqlc.narg(verify_activation) ELSE verify_activation END,
    activation_code_to_verify = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'activation_code_to_verify' THEN sqlc.narg(activation_code_to_verify) ELSE activation_code_to_verify END
WHERE id = $1
RETURNING *;

-- name: DeleteKeyStorageConfig :exec
DELETE FROM key_storage_configs WHERE id = $1;

-- name: MassInsertKeyStoreConfigBatch :copyfrom
INSERT INTO key_storage_configs
(
    id,
    created_at,

    name,
    description,
    key_driver_type,
    config_data,
    plugin_data,
    enable_activation,
    auto_activation,
    auto_activation_code,
    verify_activation,
    activation_code_to_verify
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12);

-- name: MassInsertKeyStoreCryptoKeysBatch :copyfrom
INSERT INTO key_storage_config_crypto_keys
(
    key_storage_config_id,
    crypto_key_id
)
VALUES ($1, $2);
