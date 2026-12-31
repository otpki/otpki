-- name: InsertCertificateAuthorityCertificate :one
WITH inserted_certificate AS (
    INSERT INTO certificates (
        provider_id,
        provider_metadata,
        format,
        data,
        fingerprint_sha256,
        fingerprint_sha1,
        display_name,
        serial_display,
        subject_display,
        issuer_display,
        serial_number_numeric,
        not_before,
        not_after
    ) VALUES (
        sqlc.arg(provider_id),
        sqlc.arg(provider_metadata),
        sqlc.arg(format),
        sqlc.arg(data),
        sqlc.arg(fingerprint_sha256),
        sqlc.arg(fingerprint_sha1),
        sqlc.arg(display_name),
        sqlc.arg(serial_display),
        sqlc.arg(subject_display),
        sqlc.arg(issuer_display),
        sqlc.narg(serial_number_numeric),
        sqlc.narg(not_before),
        sqlc.narg(not_after)
    )
    RETURNING id
), inserted_authority_certificate AS (
    INSERT INTO certificate_authority_certificates (
        certificate_id,
        certificate_authority_id,
        generation,
        key_id,
        alternative_key_id,
        activated_at,
        retired_at
    )
    SELECT
        inserted_certificate.id,
        sqlc.arg(certificate_authority_id),
        sqlc.narg(generation),
        sqlc.narg(key_id),
        sqlc.narg(alternative_key_id),
        sqlc.narg(activated_at),
        sqlc.narg(retired_at)
    FROM inserted_certificate
    RETURNING certificate_id
)
SELECT certificate_id FROM inserted_authority_certificate;

-- name: InsertCertificateIssuer :exec
INSERT INTO certificate_issuers (certificate_id, issuer_certificate_id)
VALUES ($1, $2)
ON CONFLICT (tenant_id, certificate_id) DO UPDATE
SET issuer_certificate_id = EXCLUDED.issuer_certificate_id;

-- name: SelectActiveCertificateAuthorityChain :many
WITH RECURSIVE credential_chain AS (
    SELECT c.id, c.format, c.data, 0::bigint AS depth
    FROM certificate_authority_certificates cac
    INNER JOIN certificates c ON c.id = cac.certificate_id
    WHERE cac.certificate_authority_id = $1
      AND cac.generation IS NOT NULL
      AND cac.activated_at IS NOT NULL
      AND cac.retired_at IS NULL
    UNION ALL
    SELECT issuer.id, issuer.format, issuer.data, credential_chain.depth + 1
    FROM credential_chain
    INNER JOIN certificate_issuers ci ON ci.certificate_id = credential_chain.id
    INNER JOIN certificates issuer ON issuer.id = ci.issuer_certificate_id
)
SELECT id, format, data FROM credential_chain ORDER BY depth ASC;

-- name: SelectRolloverCertificateAuthorityChain :many
WITH RECURSIVE credential_chain AS (
    SELECT c.id, c.format, c.data, 0::bigint AS depth
    FROM certificate_authority_certificates cac
    INNER JOIN certificates c ON c.id = cac.certificate_id
    WHERE cac.certificate_authority_id = $1
      AND cac.generation IS NOT NULL
      AND cac.activated_at IS NULL
      AND cac.retired_at IS NULL
    UNION ALL
    SELECT issuer.id, issuer.format, issuer.data, credential_chain.depth + 1
    FROM credential_chain
    INNER JOIN certificate_issuers ci ON ci.certificate_id = credential_chain.id
    INNER JOIN certificates issuer ON issuer.id = ci.issuer_certificate_id
)
SELECT id, format, data FROM credential_chain ORDER BY depth ASC;

-- name: SelectRenewedCertificateAuthorityArtifacts :many
SELECT c.id, c.format, c.data
FROM certificate_authority_certificates cac
INNER JOIN certificates c ON c.id = cac.certificate_id
WHERE cac.certificate_authority_id = $1
  AND cac.generation IS NOT NULL
  AND cac.retired_at IS NOT NULL
ORDER BY cac.generation ASC;

-- name: SelectCertificateAuthorityCertificate :one
SELECT sqlc.embed(cac), sqlc.embed(c)
FROM certificate_authority_certificates cac
INNER JOIN certificates c ON c.id = cac.certificate_id
WHERE cac.certificate_id = $1;

-- name: SelectActiveCertificateAuthorityCertificate :one
SELECT sqlc.embed(cac), sqlc.embed(c)
FROM certificate_authority_certificates cac
INNER JOIN certificates c ON c.id = cac.certificate_id
WHERE cac.certificate_authority_id = $1
  AND cac.generation IS NOT NULL
  AND cac.activated_at IS NOT NULL
  AND cac.retired_at IS NULL;

-- name: SelectCertificateAuthorityCertificatesByKeyID :many
SELECT sqlc.embed(cac), sqlc.embed(c)
FROM certificate_authority_certificates cac
INNER JOIN certificates c ON c.id = cac.certificate_id
WHERE cac.key_id = $1
ORDER BY cac.generation DESC NULLS LAST;

-- name: SelectNextCertificateAuthorityGeneration :one
SELECT (COALESCE(MAX(generation), 0) + 1)::bigint AS generation
FROM certificate_authority_certificates
WHERE certificate_authority_id = $1;

-- name: ActivateInitialCertificateAuthorityCertificate :one
UPDATE certificate_authority_certificates
SET activated_at = sqlc.arg(activated_at)
WHERE certificate_authority_id = sqlc.arg(certificate_authority_id)
  AND generation IS NOT NULL
  AND activated_at IS NULL
  AND retired_at IS NULL
RETURNING *;

-- name: ActivateCertificateAuthorityRollover :one
WITH retired AS (
    UPDATE certificate_authority_certificates AS current_certificate
    SET retired_at = sqlc.arg(activated_at)
    WHERE current_certificate.certificate_authority_id = sqlc.arg(certificate_authority_id)
      AND current_certificate.generation IS NOT NULL
      AND current_certificate.activated_at IS NOT NULL
      AND current_certificate.retired_at IS NULL
    RETURNING certificate_id
)
UPDATE certificate_authority_certificates AS staged_certificate
SET activated_at = sqlc.arg(activated_at)
WHERE staged_certificate.certificate_authority_id = sqlc.arg(certificate_authority_id)
  AND staged_certificate.generation IS NOT NULL
  AND staged_certificate.activated_at IS NULL
  AND staged_certificate.retired_at IS NULL
  AND EXISTS (SELECT 1 FROM retired)
RETURNING *;

-- name: RetireActiveCertificateAuthorityCertificate :exec
UPDATE certificate_authority_certificates
SET retired_at = $2
WHERE certificate_authority_id = $1
  AND generation IS NOT NULL
  AND activated_at IS NOT NULL
  AND retired_at IS NULL;

-- name: DeleteStagedCertificateAuthorityCertificate :exec
DELETE FROM certificates
WHERE id IN (
    SELECT certificate_id
    FROM certificate_authority_certificates
    WHERE certificate_authority_id = $1
      AND generation IS NOT NULL
      AND activated_at IS NULL
      AND retired_at IS NULL
);

-- name: MassInsertCertificateAuthorityCertificateBatch :copyfrom
INSERT INTO certificate_authority_certificates (
    certificate_id,
    certificate_authority_id,
    generation,
    key_id,
    alternative_key_id,
    activated_at,
    retired_at
) VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: SelectCertificateAuthorityLinkCertificates :many
SELECT
    tenant_id,
    certificate_id,
    certificate_authority_id,
    generation,
    key_id,
    alternative_key_id,
    created_at
FROM certificate_authority_link_certificates
WHERE certificate_authority_id = $1
ORDER BY generation ASC;

-- name: SelectNextCertificateAuthorityLinkGeneration :one
SELECT (COALESCE(MAX(generation), 0) + 1)::bigint AS generation
FROM certificate_authority_link_certificates
WHERE certificate_authority_id = $1;

-- name: InsertCertificateAuthorityLinkCertificate :exec
INSERT INTO certificate_authority_link_certificates (
    certificate_id,
    certificate_authority_id,
    generation,
    key_id,
    alternative_key_id,
    created_at
) VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (tenant_id, certificate_id) DO NOTHING;
