-- name: InsertCustomCertificateExtension :one
INSERT INTO custom_certificate_extensions
(
     oid,
    name,
    description,
    critical,
    required,
    dynamic,
    value_encoding,
    value
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id;

-- name: UpdateCustomCertificateExtension :one
UPDATE custom_certificate_extensions
SET
    updated_at = NOW(),
    oid = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'oid' THEN sqlc.narg(oid)
        ELSE oid
    END,
    name = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'name' THEN sqlc.narg(name)
        ELSE name
    END,
    description = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'description' THEN sqlc.narg(description)
        ELSE description
    END,
    critical = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'critical' THEN sqlc.narg(critical)
        ELSE critical
    END,
    required = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'required' THEN sqlc.narg(required)
        ELSE required
    END,
    dynamic = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'dynamic' THEN sqlc.narg(dynamic)
        ELSE dynamic
    END,
    value_encoding = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'value_encoding' THEN sqlc.narg(value_encoding)
        ELSE value_encoding
    END,
    value = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'value' THEN sqlc.narg(value)
        ELSE value
    END
WHERE id = $1
RETURNING *;

-- name: SelectCustomCertificateExtension :one
SELECT * FROM custom_certificate_extensions WHERE id = $1;

-- name: SelectManyCustomCertificateExtensions :many
SELECT * FROM custom_certificate_extensions WHERE id = ANY(sqlc.arg('ids')::uuid[]);

-- name: DeleteCustomCertificateExtension :exec
DELETE FROM custom_certificate_extensions WHERE id = $1;

-- name: InsertCustomExtendedKeyUsage :one
INSERT INTO custom_extended_key_usages
(
 oid,
    name,
    description
    )
VALUES ($1, $2, $3) RETURNING id;

-- name: UpdateCustomExtendedKeyUsage :one
UPDATE custom_extended_key_usages
SET
    updated_at = NOW(),
    oid = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'oid' THEN sqlc.narg(oid)
        ELSE oid
    END,
    name = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'name' THEN sqlc.narg(name)
        ELSE name
    END,
    description = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'description' THEN sqlc.narg(description)
        ELSE description
    END
WHERE id = $1
RETURNING *;

-- name: SelectCustomExtendedKeyUsage :one
SELECT * FROM custom_extended_key_usages WHERE id = $1;

-- name: SelectManyCustomExtendedKeyUsages :many
SELECT * FROM custom_extended_key_usages WHERE id = ANY(sqlc.arg('ids')::uuid[]);

-- name: DeleteCustomExtendedKeyUsage :exec
DELETE FROM custom_extended_key_usages WHERE id = $1;

-- name: MassInsertCustomCertificateExtensionBatch :copyfrom
INSERT INTO custom_certificate_extensions
(
    id,
    created_at,

    oid,
    name,
    description,
    critical,
    required,
    dynamic,
    value_encoding,
    value
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);

-- name: MassInsertCustomExtendedKeyUsageBatch :copyfrom
INSERT INTO custom_extended_key_usages
(
    id,
    created_at,
    -- updated_at,

    oid,
    name,
    description
)
VALUES ($1, $2, $3, $4, $5);
