-- name: InsertRevocationList :one
INSERT INTO revocation_lists (
    artifact,
    certificate_authority_id,
    number,
    base_crl_number,
    is_delta,
    signing_key_id,
    partition_identifier,
    this_update,
    next_update
) VALUES (
    sqlc.arg(artifact),
    sqlc.arg(certificate_authority_id),
    sqlc.arg(number),
    sqlc.narg(base_crl_number),
    sqlc.arg(is_delta),
    sqlc.arg(signing_key_id),
    sqlc.arg(partition_identifier),
    sqlc.arg(this_update),
    sqlc.arg(next_update)
) RETURNING id;

-- name: SelectRevocationList :one
SELECT * FROM revocation_lists WHERE id = $1;

-- name: SelectCurrentRevocationListsByCertificateAuthorityID :many
SELECT DISTINCT ON (partition_identifier, is_delta) *
FROM revocation_lists
WHERE certificate_authority_id = $1
ORDER BY partition_identifier, is_delta, number DESC;

-- name: SelectLatestRevocationListNumber :many
SELECT number
FROM revocation_lists
WHERE certificate_authority_id = $1
  AND partition_identifier = $2
ORDER BY number DESC
LIMIT 1;

-- name: SelectLatestRevocationListByCertificateAuthorityID :one
SELECT *
FROM revocation_lists
WHERE certificate_authority_id = $1
  AND partition_identifier = $2
  AND is_delta = $3
ORDER BY number DESC
LIMIT 1;
