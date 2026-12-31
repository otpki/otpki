-- name: InsertCertificate :one
INSERT INTO certificates (
    provider_id,
    provider_metadata,
    format,
    data,
    fingerprint_sha256,
    fingerprint_sha1,
    public_key_hash,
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
    sqlc.narg(public_key_hash),
    sqlc.arg(display_name),
    sqlc.arg(serial_display),
    sqlc.arg(subject_display),
    sqlc.arg(issuer_display),
    sqlc.narg(serial_number_numeric),
    sqlc.narg(not_before),
    sqlc.narg(not_after)
)
ON CONFLICT (tenant_id, provider_id, fingerprint_sha256) DO UPDATE SET
    provider_metadata = EXCLUDED.provider_metadata,
    fingerprint_sha1 = EXCLUDED.fingerprint_sha1,
    public_key_hash = COALESCE(EXCLUDED.public_key_hash, certificates.public_key_hash),
    display_name = EXCLUDED.display_name,
    serial_display = EXCLUDED.serial_display,
    subject_display = EXCLUDED.subject_display,
    issuer_display = EXCLUDED.issuer_display,
    serial_number_numeric = EXCLUDED.serial_number_numeric,
    not_before = EXCLUDED.not_before,
    not_after = EXCLUDED.not_after,
    updated_at = now()
RETURNING id;

-- name: InsertIssuedCertificate :exec
INSERT INTO issued_certificates (
    certificate_id,
    issued_from_certificate_profile_id,
    end_entity_id,
    issued_by_certificate_authority_id,
    issued_by_key_id,
    issued_by_alternative_key_id,
    protocol_used,
    partition_identifier
) VALUES (
    sqlc.arg(certificate_id),
    sqlc.arg(issued_from_certificate_profile_id),
    sqlc.narg(end_entity_id),
    sqlc.arg(issued_by_certificate_authority_id),
    sqlc.arg(issued_by_key_id),
    sqlc.narg(issued_by_alternative_key_id),
    sqlc.arg(protocol_used),
    sqlc.arg(partition_identifier)
);

-- name: SelectCertificate :one
SELECT
    sqlc.embed(c),
    ic.certificate_id,
    ic.issued_from_certificate_profile_id,
    ic.end_entity_id,
    ic.issued_by_certificate_authority_id,
    ic.issued_by_key_id,
    ic.issued_by_alternative_key_id,
    COALESCE(ic.protocol_used, 0) AS protocol_used,
    COALESCE(ic.partition_identifier, '') AS partition_identifier,
    ic.status_updated_at,
    ri.revoked_at,
    ri.revocation_reason,
    ri.partition_identifier AS revocation_partition_identifier,
    cac.certificate_authority_id,
    cac.generation,
    cac.key_id AS authority_key_id,
    cac.alternative_key_id AS authority_alternative_key_id,
    cac.activated_at,
    cac.retired_at
FROM certificates c
LEFT JOIN issued_certificates ic ON ic.certificate_id = c.id
LEFT JOIN revocation_info ri ON ri.certificate_id = c.id
LEFT JOIN certificate_authority_certificates cac ON cac.certificate_id = c.id
WHERE c.id = $1;

-- name: SelectCertificateBySerialNumber :one
SELECT
    sqlc.embed(c),
    ic.certificate_id,
    ic.issued_from_certificate_profile_id,
    ic.end_entity_id,
    ic.issued_by_certificate_authority_id,
    ic.issued_by_key_id,
    ic.issued_by_alternative_key_id,
    COALESCE(ic.protocol_used, 0) AS protocol_used,
    COALESCE(ic.partition_identifier, '') AS partition_identifier,
    ic.status_updated_at,
    ri.revoked_at,
    ri.revocation_reason,
    ri.partition_identifier AS revocation_partition_identifier,
    cac.certificate_authority_id,
    cac.generation,
    cac.key_id AS authority_key_id,
    cac.alternative_key_id AS authority_alternative_key_id,
    cac.activated_at,
    cac.retired_at
FROM certificates c
LEFT JOIN issued_certificates ic ON ic.certificate_id = c.id
LEFT JOIN revocation_info ri ON ri.certificate_id = c.id
LEFT JOIN certificate_authority_certificates cac ON cac.certificate_id = c.id
WHERE c.serial_display = $1
ORDER BY c.created_at DESC
LIMIT 1;

-- name: SelectIssuedCertificateIDsByIssuerAndSerial :many
SELECT c.id
FROM certificates c
INNER JOIN issued_certificates ic ON ic.certificate_id = c.id
WHERE ic.issued_by_certificate_authority_id = $1
  AND c.serial_display = $2
  AND ic.end_entity_id IS NOT NULL
ORDER BY c.created_at DESC;

-- name: SelectCertificateByProviderSerial :one
SELECT
    sqlc.embed(c),
    ic.certificate_id,
    ic.issued_from_certificate_profile_id,
    ic.end_entity_id,
    ic.issued_by_certificate_authority_id,
    ic.issued_by_key_id,
    ic.issued_by_alternative_key_id,
    COALESCE(ic.protocol_used, 0) AS protocol_used,
    COALESCE(ic.partition_identifier, '') AS partition_identifier,
    ic.status_updated_at,
    ri.revoked_at,
    ri.revocation_reason,
    ri.partition_identifier AS revocation_partition_identifier,
    cac.certificate_authority_id,
    cac.generation,
    cac.key_id AS authority_key_id,
    cac.alternative_key_id AS authority_alternative_key_id,
    cac.activated_at,
    cac.retired_at
FROM certificates c
LEFT JOIN issued_certificates ic ON ic.certificate_id = c.id
LEFT JOIN revocation_info ri ON ri.certificate_id = c.id
LEFT JOIN certificate_authority_certificates cac ON cac.certificate_id = c.id
WHERE c.provider_id = $1 AND c.serial_display = $2
ORDER BY c.created_at DESC
LIMIT 1;

-- name: LockCertificateRevocationWorkItem :exec
SELECT pg_advisory_xact_lock(hashtextextended(sqlc.arg(resource_id), 1));

-- name: SelectCertificateIDsForRevocation :many
SELECT c.id
FROM issued_certificates ic
JOIN certificates c ON c.id = ic.certificate_id
WHERE ic.issued_by_certificate_authority_id = sqlc.arg(issuer_id)
  AND (c.serial_display = sqlc.arg(serial_display)
       OR c.serial_number_numeric = sqlc.narg(serial_number_numeric)::numeric)
LIMIT 2;

-- name: SelectCertificateChain :many
WITH RECURSIVE credential_chain AS (
    SELECT c.id, c.format, c.data, 0::bigint AS depth
    FROM certificates c
    WHERE c.id = $1
    UNION ALL
    SELECT issuer.id, issuer.format, issuer.data, credential_chain.depth + 1
    FROM credential_chain
    INNER JOIN certificate_issuers ci ON ci.certificate_id = credential_chain.id
    INNER JOIN certificates issuer ON issuer.id = ci.issuer_certificate_id
)
SELECT id, format, data FROM credential_chain ORDER BY depth ASC;

-- name: SelectCertificatesByIDs :many
SELECT
    sqlc.embed(c),
    ic.certificate_id,
    ic.issued_from_certificate_profile_id,
    ic.end_entity_id,
    ic.issued_by_certificate_authority_id,
    ic.issued_by_key_id,
    ic.issued_by_alternative_key_id,
    COALESCE(ic.protocol_used, 0) AS protocol_used,
    COALESCE(ic.partition_identifier, '') AS partition_identifier,
    ic.status_updated_at,
    ri.revoked_at,
    ri.revocation_reason,
    ri.partition_identifier AS revocation_partition_identifier,
    cac.certificate_authority_id,
    cac.generation,
    cac.key_id AS authority_key_id,
    cac.alternative_key_id AS authority_alternative_key_id,
    cac.activated_at,
    cac.retired_at
FROM certificates c
LEFT JOIN issued_certificates ic ON ic.certificate_id = c.id
LEFT JOIN revocation_info ri ON ri.certificate_id = c.id
LEFT JOIN certificate_authority_certificates cac ON cac.certificate_id = c.id
WHERE c.id = ANY($1::uuid[]);

-- name: SelectCertificateChainsByIDs :many
-- Same recursive chain walk as SelectCertificateChain, but over a set of root
-- certificates. root_id carries the originating certificate so callers can
-- group each returned row back to its chain.
WITH RECURSIVE credential_chain AS (
    SELECT c.id, c.id AS root_id, c.format, c.data, 0::bigint AS depth
    FROM certificates c
    WHERE c.id = ANY($1::uuid[])
    UNION ALL
    SELECT issuer.id, credential_chain.root_id, issuer.format, issuer.data, credential_chain.depth + 1
    FROM credential_chain
    INNER JOIN certificate_issuers ci ON ci.certificate_id = credential_chain.id
    INNER JOIN certificates issuer ON issuer.id = ci.issuer_certificate_id
)
SELECT root_id, id, format, data FROM credential_chain ORDER BY root_id, depth ASC;

-- name: SelectCertificatesByEndEntityID :many
SELECT c.*
FROM issued_certificates ic
INNER JOIN certificates c ON c.id = ic.certificate_id
WHERE ic.end_entity_id = $1
ORDER BY c.created_at DESC;

-- name: SelectCertificateIDsByCertificateAuthorityID :many
SELECT c.id
FROM issued_certificates ic
INNER JOIN certificates c ON c.id = ic.certificate_id
WHERE ic.issued_by_certificate_authority_id = $1
ORDER BY c.created_at DESC;

-- name: SelectRevokedCertificateRecordsByCertificateAuthorityID :many
SELECT certificate_id, serial_number, revoked_at, revocation_reason, partition_identifier, not_after
FROM revocation_info
WHERE certificate_authority_id = $1
ORDER BY revoked_at DESC;

-- name: UpsertCertificateRevocation :execrows
INSERT INTO revocation_info (
    certificate_authority_id,
    key_id,
    certificate_id,
    serial_number,
    serial_number_numeric,
    revoked_at,
    revocation_reason,
    partition_identifier,
    not_after
) VALUES (
    sqlc.arg(certificate_authority_id),
    sqlc.arg(key_id),
    sqlc.narg(certificate_id),
    sqlc.arg(serial_number),
    sqlc.narg(serial_number_numeric),
    sqlc.arg(revoked_at),
    sqlc.arg(revocation_reason),
    sqlc.arg(partition_identifier),
    sqlc.narg(not_after)
)
ON CONFLICT (tenant_id, certificate_authority_id, key_id, serial_number) DO UPDATE SET
    certificate_id = COALESCE(EXCLUDED.certificate_id, revocation_info.certificate_id),
    revoked_at = EXCLUDED.revoked_at,
    revocation_reason = EXCLUDED.revocation_reason,
    partition_identifier = EXCLUDED.partition_identifier,
    not_after = COALESCE(EXCLUDED.not_after, revocation_info.not_after),
    updated_at = NOW()
WHERE sqlc.narg(approval_requested_at)::timestamptz IS NULL
   OR revocation_info.updated_at <= sqlc.narg(approval_requested_at);

-- name: SelectRevocationInfoByCertificateAuthority :many
SELECT *
FROM revocation_info
WHERE certificate_authority_id = sqlc.arg(certificate_authority_id)
  AND partition_identifier = sqlc.arg(partition_identifier)
  AND (sqlc.narg(revoked_before)::timestamptz IS NULL OR revoked_at <= sqlc.narg(revoked_before)::timestamptz)
  AND (sqlc.narg(revoked_after)::timestamptz IS NULL OR revoked_at > sqlc.narg(revoked_after)::timestamptz)
  AND (sqlc.arg(include_expired)::boolean OR not_after IS NULL OR not_after > NOW())
ORDER BY revoked_at DESC;

-- name: SelectRevocationInfoByCertificateID :one
SELECT * FROM revocation_info WHERE certificate_id = $1;

-- name: SelectCertificateAuthorityKeyIDs :many
-- every key a certificate authority has ever used: current and staged keys on
-- the authority row, keys attached to managed CA certificate generations and
-- link certificates, keys that signed issued certificates, and keys already
-- recorded in revocation state.
SELECT k.key_id::uuid AS key_id FROM issued_certificates ic
CROSS JOIN LATERAL unnest(ARRAY[ic.issued_by_key_id, ic.issued_by_alternative_key_id]) AS k(key_id)
WHERE ic.issued_by_certificate_authority_id = $1 AND k.key_id IS NOT NULL
UNION
SELECT k.key_id::uuid AS key_id FROM certificate_authority_certificates cac
CROSS JOIN LATERAL unnest(ARRAY[cac.key_id, cac.alternative_key_id]) AS k(key_id)
WHERE cac.certificate_authority_id = $1 AND k.key_id IS NOT NULL
UNION
SELECT k.key_id::uuid AS key_id FROM certificate_authority_link_certificates calc
CROSS JOIN LATERAL unnest(ARRAY[calc.key_id, calc.alternative_key_id]) AS k(key_id)
WHERE calc.certificate_authority_id = $1 AND k.key_id IS NOT NULL
UNION
SELECT k.key_id::uuid AS key_id FROM certificate_authorities ca
CROSS JOIN LATERAL unnest(ARRAY[ca.key, ca.alternative_key, ca.rollover_key, ca.rollover_alternative_key]) AS k(key_id)
WHERE ca.id = $1 AND k.key_id IS NOT NULL
UNION
SELECT ri.key_id FROM revocation_info ri WHERE ri.certificate_authority_id = $1;

-- name: SelectExistingCertificateIDs :many
SELECT id FROM certificates WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- name: MassInsertCertificateBatch :copyfrom
INSERT INTO certificates (
    id,
    created_at,
    updated_at,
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
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16
);

-- name: MassInsertIssuedCertificateBatch :copyfrom
INSERT INTO issued_certificates (
    certificate_id,
    issued_from_certificate_profile_id,
    end_entity_id,
    issued_by_certificate_authority_id,
    issued_by_key_id,
    issued_by_alternative_key_id,
    protocol_used,
    partition_identifier,
    status_updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: MassInsertCertificateIssuerBatch :copyfrom
INSERT INTO certificate_issuers (certificate_id, issuer_certificate_id)
VALUES ($1, $2);

-- name: MassInsertRevocationInfoBatch :copyfrom
INSERT INTO revocation_info (
    certificate_authority_id,
    key_id,
    certificate_id,
    serial_number,
    serial_number_numeric,
    revoked_at,
    revocation_reason,
    partition_identifier,
    not_after,
    updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);

-- name: SelectCertificateAuthorityByFingerprintSHA256 :one
SELECT
    cac.certificate_authority_id
FROM certificate_authority_certificates cac
JOIN certificates c ON c.id = cac.certificate_id
WHERE c.fingerprint_sha256 = $1
LIMIT 1;

-- name: SelectCertificateAuthorityByFingerprintSHA1 :one
SELECT
    cac.certificate_authority_id
FROM certificate_authority_certificates cac
JOIN certificates c ON c.id = cac.certificate_id
WHERE c.fingerprint_sha1 = $1
LIMIT 1;

-- name: SelectIssuedCertificatesWithoutPublicKeyHash :many
SELECT c.id, c.format, c.data
FROM certificates c
JOIN issued_certificates ic ON ic.certificate_id = c.id
WHERE ic.issued_by_certificate_authority_id = $1 AND c.provider_id = $2 AND c.public_key_hash IS NULL;

-- name: SetCertificatePublicKeyHash :exec
UPDATE certificates SET public_key_hash = $2 WHERE id = $1;

-- name: CertificatePublicKeyExists :one
SELECT EXISTS (
    SELECT 1 FROM certificates c
    JOIN issued_certificates ic ON ic.certificate_id = c.id
    WHERE ic.issued_by_certificate_authority_id = sqlc.arg(issued_by_certificate_authority_id)
      AND c.public_key_hash = sqlc.arg(public_key_hash)
      AND c.provider_id = sqlc.arg(provider_id)
      AND (sqlc.arg(reject_key_reuse)::boolean
           OR sqlc.narg(end_entity_id)::uuid IS NULL
           OR ic.end_entity_id IS DISTINCT FROM sqlc.narg(end_entity_id)::uuid)
);
