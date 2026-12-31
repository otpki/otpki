-- name: InsertCertificateAuthority :one
INSERT INTO certificate_authorities (
    name,
    description,
    status,
    key,
    alternative_key,
    rollover_key,
    rollover_alternative_key,
    issuer,
    issuer_certificate_authority_id,
    certificate_profile_id,
    ephemeral_end_entity,
    ephemeral_certificate,
    leave_end_entity_unfinished,
    reject_key_reuse,
    enforce_unique_public_keys,
    add_edit_end_entity_approval_profile_id,
    revocation_approval_profile_id,
    ca_activation_approval_profile_id,
    key_recovery_approval_profile_id,
    revocation_reason,
    revoked_at,
    provider_id,
    provider_config
) VALUES (
    sqlc.arg(name),
    sqlc.arg(description),
    sqlc.arg(status),
    sqlc.arg(key),
    sqlc.narg(alternative_key),
    sqlc.narg(rollover_key),
    sqlc.narg(rollover_alternative_key),
    sqlc.arg(issuer),
    sqlc.narg(issuer_certificate_authority_id),
    sqlc.arg(certificate_profile_id),
    sqlc.arg(ephemeral_end_entity),
    sqlc.arg(ephemeral_certificate),
    sqlc.arg(leave_end_entity_unfinished),
    sqlc.arg(reject_key_reuse),
    sqlc.arg(enforce_unique_public_keys),
    sqlc.narg(add_edit_end_entity_approval_profile_id),
    sqlc.narg(revocation_approval_profile_id),
    sqlc.narg(ca_activation_approval_profile_id),
    sqlc.narg(key_recovery_approval_profile_id),
    sqlc.arg(revocation_reason),
    sqlc.narg(revoked_at),
    sqlc.arg(provider_id),
    sqlc.arg(provider_config)
) RETURNING id;

-- name: SelectCertificateAuthority :one
SELECT
    sqlc.embed(ca),
    COALESCE(
        (SELECT ARRAY_AGG(cap.publisher_id ORDER BY cap.publisher_id)
         FROM certificate_authority_publishers cap
         WHERE cap.certificate_authority_id = ca.id),
        '{}'::uuid[]
    )::uuid[] AS publisher_ids
FROM certificate_authorities ca
WHERE ca.id = $1;

-- name: SelectCertificateAuthorityForUpdate :one
SELECT * FROM certificate_authorities WHERE id = $1 FOR UPDATE;

-- name: DeleteCertificateAuthority :exec
DELETE FROM certificate_authorities WHERE id = $1;

-- name: ReplaceCertificateAuthorityPublishers :exec
WITH deleted AS (
    DELETE FROM certificate_authority_publishers
    WHERE certificate_authority_id = sqlc.arg(certificate_authority_id)
    RETURNING 1
)
INSERT INTO certificate_authority_publishers (certificate_authority_id, publisher_id)
SELECT sqlc.arg(certificate_authority_id), publisher_id
FROM unnest(sqlc.arg(publisher_ids)::uuid[]) AS publisher_id
CROSS JOIN (SELECT count(*) FROM deleted) AS _deleted
ON CONFLICT DO NOTHING;

-- name: UpdateCertificateAuthority :one
UPDATE certificate_authorities
SET
    updated_at = NOW(),
    name = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'name' THEN sqlc.narg(name) ELSE name END,
    description = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'description' THEN sqlc.narg(description) ELSE description END,
    status = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'status' THEN sqlc.narg(status) ELSE status END,
    issuer = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'issuer' THEN sqlc.narg(issuer) ELSE issuer END,
    issuer_certificate_authority_id = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'issuer_certificate_authority_id' THEN sqlc.narg(issuer_certificate_authority_id) ELSE issuer_certificate_authority_id END,
    certificate_profile_id = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'certificate_profile_id' THEN sqlc.narg(certificate_profile_id) ELSE certificate_profile_id END,
    ephemeral_end_entity = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'ephemeral_end_entity' THEN sqlc.narg(ephemeral_end_entity) ELSE ephemeral_end_entity END,
    ephemeral_certificate = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'ephemeral_certificate' THEN sqlc.narg(ephemeral_certificate) ELSE ephemeral_certificate END,
    leave_end_entity_unfinished = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'leave_end_entity_unfinished' THEN sqlc.narg(leave_end_entity_unfinished) ELSE leave_end_entity_unfinished END,
    reject_key_reuse = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'reject_key_reuse' THEN sqlc.narg(reject_key_reuse) ELSE reject_key_reuse END,
    enforce_unique_public_keys = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'enforce_unique_public_keys' THEN sqlc.narg(enforce_unique_public_keys) ELSE enforce_unique_public_keys END,
    add_edit_end_entity_approval_profile_id = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'add_edit_end_entity_approval_profile_id' THEN sqlc.narg(add_edit_end_entity_approval_profile_id) ELSE add_edit_end_entity_approval_profile_id END,
    revocation_approval_profile_id = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'revocation_approval_profile_id' THEN sqlc.narg(revocation_approval_profile_id) ELSE revocation_approval_profile_id END,
    ca_activation_approval_profile_id = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'ca_activation_approval_profile_id' THEN sqlc.narg(ca_activation_approval_profile_id) ELSE ca_activation_approval_profile_id END,
    key_recovery_approval_profile_id = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'key_recovery_approval_profile_id' THEN sqlc.narg(key_recovery_approval_profile_id) ELSE key_recovery_approval_profile_id END,
    revocation_reason = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'revocation_reason' THEN sqlc.narg(revocation_reason) ELSE revocation_reason END,
    revoked_at = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'revoked_at' THEN sqlc.narg(revoked_at) ELSE revoked_at END,
    provider_config = CASE WHEN sqlc.narg(field_mask)::jsonb ? 'provider_config' THEN sqlc.narg(provider_config) ELSE provider_config END
WHERE certificate_authorities.id = sqlc.arg(id)
  AND (sqlc.narg('expected_updated_at')::timestamptz IS NULL OR certificate_authorities.updated_at = sqlc.narg('expected_updated_at')::timestamptz)
RETURNING *;

-- name: SetCertificateAuthorityRolloverKeys :one
UPDATE certificate_authorities
SET rollover_key = $2, rollover_alternative_key = $3, updated_at = NOW()
WHERE id = $1
RETURNING *;

-- name: ClearCertificateAuthorityRolloverKeys :one
UPDATE certificate_authorities
SET rollover_key = NULL, rollover_alternative_key = NULL, updated_at = NOW()
WHERE id = $1
RETURNING *;

-- name: PromoteCertificateAuthorityRolloverKeys :one
UPDATE certificate_authorities
SET
    key = rollover_key,
    alternative_key = rollover_alternative_key,
    rollover_key = NULL,
    rollover_alternative_key = NULL,
    updated_at = NOW()
WHERE id = $1 AND rollover_key IS NOT NULL
RETURNING *;

-- name: MassInsertCertificateAuthorityBatch :copyfrom
INSERT INTO certificate_authorities (
    id,
    created_at,
    updated_at,
    name,
    description,
    status,
    key,
    alternative_key,
    rollover_key,
    rollover_alternative_key,
    issuer,
    issuer_certificate_authority_id,
    certificate_profile_id,
    ephemeral_end_entity,
    ephemeral_certificate,
    leave_end_entity_unfinished,
    reject_key_reuse,
    enforce_unique_public_keys,
    add_edit_end_entity_approval_profile_id,
    revocation_approval_profile_id,
    ca_activation_approval_profile_id,
    key_recovery_approval_profile_id,
    revocation_reason,
    revoked_at,
    provider_id,
    provider_config
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
    $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26
);
