-- name: InsertEndEntity :one
WITH inserted_end_entity AS (
    INSERT INTO end_entities (
        id,
        login_id,
        display_name,
        status,
        email,
        password,
        password_clear,
        description,
        key_recoverable,
        end_entity_profile_id,
        certificate_profile_id,
        certificate_authority_id,
        validity_start_time_offset,
        validity_start_date,
        validity_end_time_offset,
        validity_end_date,
        remaining_requests,
        provider_id,
        provider_config
    ) VALUES (
        sqlc.arg('id'),
        sqlc.arg('login_id'),
        sqlc.arg('display_name'),
        sqlc.arg('status'),
        sqlc.arg('email'),
        sqlc.arg('password'),
        sqlc.narg('password_clear'),
        sqlc.arg('description'),
        sqlc.arg('key_recoverable'),
        sqlc.arg('end_entity_profile_id'),
        sqlc.arg('certificate_profile_id'),
        sqlc.arg('certificate_authority_id'),
        sqlc.arg('validity_start_time_offset'),
        sqlc.narg('validity_start_date'),
        sqlc.arg('validity_end_time_offset'),
        sqlc.narg('validity_end_date'),
        sqlc.arg('remaining_requests'),
        sqlc.arg('provider_id'),
        sqlc.arg('provider_config')
    )
    RETURNING id
), inserted_publishers AS (
    INSERT INTO end_entity_publishers (end_entity_id, publisher_id)
    SELECT inserted_end_entity.id, publisher_id
    FROM inserted_end_entity
    CROSS JOIN LATERAL unnest(sqlc.arg('publisher_ids')::uuid[]) AS publisher(publisher_id)
    ON CONFLICT DO NOTHING
)
SELECT id FROM inserted_end_entity;

-- name: DeleteEndEntity :exec
DELETE FROM end_entities WHERE id = $1;

-- name: SelectEndEntity :one
SELECT
    sqlc.embed(ee),
    COALESCE(
        ARRAY_AGG(eep.publisher_id ORDER BY eep.publisher_id) FILTER (WHERE eep.publisher_id IS NOT NULL),
        '{}'
    )::uuid[] AS publisher_ids
FROM end_entities ee
LEFT JOIN end_entity_publishers eep ON eep.end_entity_id = ee.id
WHERE ee.id = $1
GROUP BY ee.id;

-- name: SelectEndEntityForUpdate :one
SELECT
    sqlc.embed(ee),
    COALESCE(
        (SELECT ARRAY_AGG(eep.publisher_id ORDER BY eep.publisher_id) FILTER (WHERE eep.publisher_id IS NOT NULL)
         FROM end_entity_publishers eep
         WHERE eep.end_entity_id = ee.id),
        '{}'
    )::uuid[] AS publisher_ids
FROM end_entities ee
WHERE ee.id = $1
FOR UPDATE OF ee;

-- name: SelectEndEntityByLoginId :one
SELECT
    sqlc.embed(ee),
    COALESCE(
        ARRAY_AGG(eep.publisher_id ORDER BY eep.publisher_id) FILTER (WHERE eep.publisher_id IS NOT NULL),
        '{}'
    )::uuid[] AS publisher_ids
FROM end_entities ee
LEFT JOIN end_entity_publishers eep ON eep.end_entity_id = ee.id
WHERE ee.login_id = $1
GROUP BY ee.id;

-- name: UpdateEndEntity :one
WITH updated_end_entity AS (
    UPDATE end_entities
    SET
        updated_at = NOW(),
        login_id = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'login_id' THEN sqlc.narg('login_id')
            ELSE login_id
        END,
        display_name = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'display_name' THEN sqlc.narg('display_name')
            ELSE display_name
        END,
        status = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'status' THEN sqlc.narg('status')
            ELSE status
        END,
        email = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'email' THEN sqlc.narg('email')
            ELSE email
        END,
        password = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'password' THEN sqlc.narg('password')
            ELSE password
        END,
        password_clear = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'password_clear' THEN sqlc.narg('password_clear')
            ELSE password_clear
        END,
        description = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'description' THEN sqlc.narg('description')
            ELSE description
        END,
        key_recoverable = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'key_recoverable' THEN sqlc.narg('key_recoverable')
            ELSE key_recoverable
        END,
        end_entity_profile_id = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'end_entity_profile_id' THEN sqlc.arg('end_entity_profile_id')
            ELSE end_entity_profile_id
        END,
        certificate_profile_id = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'certificate_profile_id' THEN sqlc.narg('certificate_profile_id')
            ELSE certificate_profile_id
        END,
        certificate_authority_id = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'certificate_authority_id' THEN sqlc.narg('certificate_authority_id')
            ELSE certificate_authority_id
        END,
        validity_start_time_offset = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'validity_start_time_offset' THEN sqlc.narg('validity_start_time_offset')
            ELSE validity_start_time_offset
        END,
        validity_start_date = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'validity_start_date' THEN sqlc.narg('validity_start_date')
            ELSE validity_start_date
        END,
        validity_end_time_offset = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'validity_end_time_offset' THEN sqlc.narg('validity_end_time_offset')
            ELSE validity_end_time_offset
        END,
        validity_end_date = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'validity_end_date' THEN sqlc.narg('validity_end_date')
            ELSE validity_end_date
        END,
        remaining_requests = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'remaining_requests' THEN sqlc.narg('remaining_requests')
            ELSE remaining_requests
        END,
        provider_id = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'provider_id' THEN sqlc.narg('provider_id')
            ELSE provider_id
        END,
        provider_config = CASE
            WHEN sqlc.narg('field_mask')::jsonb ? 'provider_config' THEN sqlc.narg('provider_config')
            ELSE provider_config
        END
    WHERE end_entities.id = sqlc.arg('id')
      AND (sqlc.narg('expected_updated_at')::timestamptz IS NULL OR end_entities.updated_at = sqlc.narg('expected_updated_at')::timestamptz)
    RETURNING id
), deleted_publishers AS (
    DELETE FROM end_entity_publishers eep
    USING updated_end_entity uee
    WHERE eep.end_entity_id = uee.id
      AND sqlc.narg('field_mask')::jsonb ? 'publisher_ids'
    RETURNING 1
), inserted_publishers AS (
    INSERT INTO end_entity_publishers (end_entity_id, publisher_id)
    SELECT uee.id, publisher_id
    FROM updated_end_entity uee
    CROSS JOIN LATERAL unnest(sqlc.arg('publisher_ids')::uuid[]) AS publisher(publisher_id)
    CROSS JOIN (SELECT count(*) FROM deleted_publishers) deleted
    WHERE sqlc.narg('field_mask')::jsonb ? 'publisher_ids'
    ON CONFLICT DO NOTHING
)
SELECT
    sqlc.embed(ee),
    COALESCE(
        ARRAY_AGG(eep.publisher_id ORDER BY eep.publisher_id) FILTER (WHERE eep.publisher_id IS NOT NULL),
        '{}'
    )::uuid[] AS publisher_ids
FROM updated_end_entity uee
JOIN end_entities ee ON ee.id = uee.id
LEFT JOIN end_entity_publishers eep ON eep.end_entity_id = ee.id
GROUP BY ee.id;

-- name: ConsumeEndEntityEnrollmentRequest :one
UPDATE end_entities
SET
    updated_at = NOW(),
    remaining_requests = GREATEST(remaining_requests - 1, 0),
    status = CASE
        WHEN GREATEST(remaining_requests - 1, 0) = 0 THEN sqlc.arg('status_when_zero')::integer
        ELSE sqlc.arg('status_when_gt_zero')::integer
    END
WHERE end_entities.id = sqlc.arg('id')
  AND (sqlc.narg('expected_updated_at')::timestamptz IS NULL OR end_entities.updated_at = sqlc.narg('expected_updated_at')::timestamptz)
RETURNING status, remaining_requests;

-- name: ExpireEndEntityPasswords :many
-- Moves NEW end entities to GENERATED when their end entity profile enables
-- password expiration and they have not enrolled within the profile's
-- configured window since they were last edited. The stored password is
-- cleared so it cannot be reused even if the status is later reset.
--
-- The scan is profile-driven. when no profile enables expiration, the EE
-- index is never probed regardless of how many NEW rows exist. The
-- materialized cutoff lets Postgres use the (end_entity_profile_id, status,
-- updated_at) index for a per-profile range scan instead of filtering every
-- NEW row. The batch limit bounds the transaction size so a mass expiry
-- drains over successive worker runs instead of locking rows at once.
WITH expiring_profiles AS MATERIALIZED (
    SELECT id, NOW() - password_expiration AS cutoff
    FROM end_entity_profiles
    WHERE password_expiration > INTERVAL '0'
)
UPDATE end_entities
SET
    updated_at = NOW(),
    status = sqlc.arg('generated_status')::integer,
    password = '',
    password_clear = NULL
WHERE id = ANY(ARRAY(
    SELECT ee.id
    FROM end_entities ee
    JOIN expiring_profiles ep
        ON ee.end_entity_profile_id = ep.id
        AND ee.updated_at <= ep.cutoff
    WHERE ee.status = sqlc.arg('new_status')::integer
    LIMIT sqlc.arg('batch_size')::integer
))
RETURNING id;

-- name: MassInsertEndEntityBatch :copyfrom
INSERT INTO end_entities (
    id,
    created_at,
    updated_at,
    login_id,
    display_name,
    status,
    email,
    password,
    password_clear,
    description,
    key_recoverable,
    end_entity_profile_id,
    certificate_profile_id,
    certificate_authority_id,
    validity_start_time_offset,
    validity_start_date,
    validity_end_time_offset,
    validity_end_date,
    remaining_requests,
    provider_id,
    provider_config
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
    $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21
);

-- name: MassInsertEndEntityPublishersBatch :copyfrom
INSERT INTO end_entity_publishers (
    end_entity_id,
    publisher_id
) VALUES (
    $1, $2
);
