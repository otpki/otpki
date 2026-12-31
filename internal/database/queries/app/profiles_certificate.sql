-- name: InsertCertificateProfile :one
WITH inserted_profile AS (
    INSERT INTO certificate_profiles (
        name,
        description,
        purpose,
        validity_duration,
        validity_end_date,
        validity_offset,
        allow_validity_override,
        allow_expired_validity_end_date,
        forbidden_expiration_days,
        expiration_adjustment_direction,
        ephemeral_certificate,
        add_edit_end_entity_approval_profile_id,
        revocation_approval_profile_id,
        key_recovery_approval_profile_id,
        provider_id,
        provider_config
    ) VALUES (
        sqlc.arg('name'),
        sqlc.arg('description'),
        sqlc.arg('purpose'),
        sqlc.arg('validity_duration'),
        sqlc.arg('validity_end_date'),
        sqlc.arg('validity_offset'),
        sqlc.arg('allow_validity_override'),
        sqlc.arg('allow_expired_validity_end_date'),
        sqlc.arg('forbidden_expiration_days'),
        sqlc.arg('expiration_adjustment_direction'),
        sqlc.arg('ephemeral_certificate'),
        sqlc.arg('add_edit_end_entity_approval_profile_id'),
        sqlc.arg('revocation_approval_profile_id'),
        sqlc.arg('key_recovery_approval_profile_id'),
        sqlc.arg('provider_id'),
        sqlc.arg('provider_config')
    )
    RETURNING id
),
inserted_certificate_authorities AS (
    INSERT INTO certificate_profile_certificate_authorities (
        certificate_profile_id,
        certificate_authority_id
    )
    SELECT inserted_profile.id, certificate_authority_id
    FROM inserted_profile
    CROSS JOIN LATERAL unnest(sqlc.arg('allowed_certificate_authority_ids')::uuid[]) AS certificate_authorities(certificate_authority_id)
    ON CONFLICT DO NOTHING
),
inserted_publishers AS (
    INSERT INTO certificate_profile_publishers (
        certificate_profile_id,
        publisher_id
    )
    SELECT inserted_profile.id, publisher_id
    FROM inserted_profile
    CROSS JOIN LATERAL unnest(sqlc.arg('publisher_ids')::uuid[]) AS publishers(publisher_id)
    ON CONFLICT DO NOTHING
)
SELECT id FROM inserted_profile;

-- name: SelectCertificateProfile :one
SELECT
    sqlc.embed(certificate_profiles),
    COALESCE((
        SELECT ARRAY_AGG(certificate_authority_id ORDER BY certificate_authority_id)
        FROM certificate_profile_certificate_authorities
        WHERE certificate_profile_id = certificate_profiles.id
    ), '{}')::uuid[] AS allowed_certificate_authority_ids,
    COALESCE((
        SELECT ARRAY_AGG(publisher_id ORDER BY publisher_id)
        FROM certificate_profile_publishers
        WHERE certificate_profile_id = certificate_profiles.id
    ), '{}')::uuid[] AS publisher_ids
FROM certificate_profiles
WHERE id = sqlc.arg('id');

-- name: SelectCertificateProfileByName :one
SELECT
    sqlc.embed(certificate_profiles),
    COALESCE((
        SELECT ARRAY_AGG(certificate_authority_id ORDER BY certificate_authority_id)
        FROM certificate_profile_certificate_authorities
        WHERE certificate_profile_id = certificate_profiles.id
    ), '{}')::uuid[] AS allowed_certificate_authority_ids,
    COALESCE((
        SELECT ARRAY_AGG(publisher_id ORDER BY publisher_id)
        FROM certificate_profile_publishers
        WHERE certificate_profile_id = certificate_profiles.id
    ), '{}')::uuid[] AS publisher_ids
FROM certificate_profiles
WHERE name = sqlc.arg('name');

-- name: UpdateCertificateProfile :one
WITH updated_profile AS (
    UPDATE certificate_profiles
    SET
        updated_at = NOW(),
        name = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'name' THEN sqlc.narg('name') ELSE name END,
        description = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'description' THEN sqlc.narg('description') ELSE description END,
        purpose = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'purpose' THEN sqlc.narg('purpose') ELSE purpose END,
        validity_duration = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'validity_duration' THEN sqlc.narg('validity_duration') ELSE validity_duration END,
        validity_end_date = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'validity_end_date' THEN sqlc.narg('validity_end_date') ELSE validity_end_date END,
        validity_offset = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'validity_offset' THEN sqlc.narg('validity_offset') ELSE validity_offset END,
        allow_validity_override = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'allow_validity_override' THEN sqlc.narg('allow_validity_override') ELSE allow_validity_override END,
        allow_expired_validity_end_date = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'allow_expired_validity_end_date' THEN sqlc.narg('allow_expired_validity_end_date') ELSE allow_expired_validity_end_date END,
        forbidden_expiration_days = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'forbidden_expiration_days' THEN sqlc.narg('forbidden_expiration_days') ELSE forbidden_expiration_days END,
        expiration_adjustment_direction = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'expiration_adjustment_direction' THEN sqlc.narg('expiration_adjustment_direction') ELSE expiration_adjustment_direction END,
        ephemeral_certificate = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'ephemeral_certificate' THEN sqlc.narg('ephemeral_certificate') ELSE ephemeral_certificate END,
        add_edit_end_entity_approval_profile_id = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'add_edit_end_entity_approval_profile_id' THEN sqlc.narg('add_edit_end_entity_approval_profile_id') ELSE add_edit_end_entity_approval_profile_id END,
        revocation_approval_profile_id = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'revocation_approval_profile_id' THEN sqlc.narg('revocation_approval_profile_id') ELSE revocation_approval_profile_id END,
        key_recovery_approval_profile_id = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'key_recovery_approval_profile_id' THEN sqlc.narg('key_recovery_approval_profile_id') ELSE key_recovery_approval_profile_id END,
        provider_id = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'provider_id' THEN sqlc.narg('provider_id') ELSE provider_id END,
        provider_config = CASE WHEN sqlc.narg('field_mask')::jsonb ? 'provider_config' THEN sqlc.narg('provider_config') ELSE provider_config END
    WHERE id = sqlc.arg('id')
    RETURNING id
),
deleted_certificate_authorities AS (
    DELETE FROM certificate_profile_certificate_authorities AS relation
    USING updated_profile
    WHERE relation.certificate_profile_id = updated_profile.id
      AND sqlc.narg('field_mask')::jsonb ? 'allowed_certificate_authority_ids'
    RETURNING 1
),
inserted_certificate_authorities AS (
    INSERT INTO certificate_profile_certificate_authorities (
        certificate_profile_id,
        certificate_authority_id
    )
    SELECT updated_profile.id, certificate_authority_id
    FROM updated_profile
    CROSS JOIN LATERAL unnest(sqlc.arg('allowed_certificate_authority_ids')::uuid[]) AS certificate_authorities(certificate_authority_id)
    CROSS JOIN (SELECT COUNT(*) FROM deleted_certificate_authorities) AS deleted
    WHERE sqlc.narg('field_mask')::jsonb ? 'allowed_certificate_authority_ids'
    ON CONFLICT DO NOTHING
),
deleted_publishers AS (
    DELETE FROM certificate_profile_publishers AS relation
    USING updated_profile
    WHERE relation.certificate_profile_id = updated_profile.id
      AND sqlc.narg('field_mask')::jsonb ? 'publisher_ids'
    RETURNING 1
),
inserted_publishers AS (
    INSERT INTO certificate_profile_publishers (
        certificate_profile_id,
        publisher_id
    )
    SELECT updated_profile.id, publisher_id
    FROM updated_profile
    CROSS JOIN LATERAL unnest(sqlc.arg('publisher_ids')::uuid[]) AS publishers(publisher_id)
    CROSS JOIN (SELECT COUNT(*) FROM deleted_publishers) AS deleted
    WHERE sqlc.narg('field_mask')::jsonb ? 'publisher_ids'
    ON CONFLICT DO NOTHING
)
SELECT id FROM updated_profile;

-- name: DeleteCertificateProfile :exec
DELETE FROM certificate_profiles
WHERE id = sqlc.arg('id');

-- name: MassInsertCertificateProfileBatch :copyfrom
INSERT INTO certificate_profiles (
    id,
    created_at,
    updated_at,
    name,
    description,
    purpose,
    validity_duration,
    validity_end_date,
    validity_offset,
    allow_validity_override,
    allow_expired_validity_end_date,
    forbidden_expiration_days,
    expiration_adjustment_direction,
    ephemeral_certificate,
    add_edit_end_entity_approval_profile_id,
    revocation_approval_profile_id,
    key_recovery_approval_profile_id,
    provider_id,
    provider_config
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9,
    $10, $11, $12, $13, $14, $15, $16, $17, $18, $19
);

-- name: MassInsertCertificateProfileCertificateAuthorities :copyfrom
INSERT INTO certificate_profile_certificate_authorities (
    certificate_profile_id,
    certificate_authority_id
) VALUES ($1, $2);

-- name: MassInsertCertificateProfilePublishers :copyfrom
INSERT INTO certificate_profile_publishers (
    certificate_profile_id,
    publisher_id
) VALUES ($1, $2);
