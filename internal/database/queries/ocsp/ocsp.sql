-- name: SyncOCSPStatusWorkQueue :many
-- One statement: serialize per-cursor, scan the status view past the cursor,
-- enqueue rows whose status class is enabled for preproduction, advance the
-- cursor to the last observed row, and return the batch for anchor hydration.
WITH locked AS MATERIALIZED (
    SELECT pg_advisory_xact_lock(hashtext(sqlc.arg(cursor_name))) AS l
),
cur AS (
    SELECT c.after_updated_at, c.after_certificate_id
    FROM ocsp_status_harvest_cursor c
    CROSS JOIN locked
    WHERE c.name = sqlc.arg(cursor_name)
    FOR UPDATE
),
params AS MATERIALIZED (
    SELECT
        COALESCE((SELECT after_updated_at FROM cur), 'epoch'::timestamptz) AS after_ts,
        COALESCE((SELECT after_certificate_id FROM cur), '00000000-0000-0000-0000-000000000000'::uuid) AS after_id
),
batch AS MATERIALIZED (
    SELECT v.*
    FROM ocsp_certificate_status v, params p
    WHERE (v.status_updated_at, v.certificate_id) > (p.after_ts, p.after_id)
      AND (sqlc.narg(certificate_authority_ids)::uuid[] IS NULL
           OR v.issued_by_certificate_authority_id = ANY(sqlc.narg(certificate_authority_ids)::uuid[]))
      AND v.serial_number IS NOT NULL
      AND v.issuer_certificate_data IS NOT NULL
      AND lower(v.issuer_certificate_format) IN ('x509-der', 'x509-pem')
    ORDER BY v.status_updated_at, v.certificate_id
    LIMIT sqlc.arg(batch_size)::int
),
enq AS (
    INSERT INTO ocsp_preproduction_work (protocol_name, certificate_id, status_updated_at, priority, due_at, updated_at)
    SELECT sqlc.arg(protocol_name), b.certificate_id, b.status_updated_at,
           CASE WHEN b.status = 'revoked'
                THEN sqlc.arg(priority_revoked)::int2
                ELSE sqlc.arg(priority_fresh)::int2 END,
           sqlc.arg(due_at),
           NOW()
    FROM batch b
    WHERE (b.status = 'good' AND sqlc.arg(enqueue_good)::bool)
       OR (b.status = 'revoked' AND sqlc.arg(enqueue_revoked)::bool)
    ON CONFLICT (tenant_id, protocol_name, certificate_id) DO UPDATE SET
        status_updated_at = EXCLUDED.status_updated_at,
        priority = GREATEST(ocsp_preproduction_work.priority, EXCLUDED.priority),
        due_at = LEAST(ocsp_preproduction_work.due_at, EXCLUDED.due_at),
        lease_token = NULL,
        lease_until = NULL,
        last_error = NULL,
        updated_at = NOW()
    WHERE ocsp_preproduction_work.status_updated_at <= EXCLUDED.status_updated_at
),
adv AS (
    INSERT INTO ocsp_status_harvest_cursor (name, after_updated_at, after_certificate_id, updated_at)
    SELECT sqlc.arg(cursor_name), b.status_updated_at, b.certificate_id, NOW()
    FROM batch b
    ORDER BY b.status_updated_at DESC, b.certificate_id DESC
    LIMIT 1
    ON CONFLICT (tenant_id, name) DO UPDATE SET
        after_updated_at = EXCLUDED.after_updated_at,
        after_certificate_id = EXCLUDED.after_certificate_id,
        updated_at = NOW()
    WHERE (ocsp_status_harvest_cursor.after_updated_at, ocsp_status_harvest_cursor.after_certificate_id)
       <= (EXCLUDED.after_updated_at, EXCLUDED.after_certificate_id)
)
SELECT b.* FROM batch b
ORDER BY b.status_updated_at, b.certificate_id;

-- name: ReapOrphanedPreproductionWork :execrows
-- Work rows whose status row disappeared (certificate deleted). The queue key
-- is a view key, so orphan detection is a view anti-join.
DELETE FROM ocsp_preproduction_work w
WHERE w.protocol_name = sqlc.arg(protocol_name)
  AND NOT EXISTS (
      SELECT 1 FROM ocsp_certificate_status v WHERE v.certificate_id = w.certificate_id
  );

-- name: GetOCSPStatusByCertID :one
-- Exact CertID lookup: certificate_ids resolves (hash alg, issuer name hash,
-- issuer key hash, serial) to the certificate; the view supplies status.
SELECT v.*
FROM certificate_ids cid
JOIN ocsp_certificate_status v ON v.source_certificate_id = cid.certificate_id
WHERE cid.hash_algorithm = sqlc.arg(hash_algorithm)
  AND cid.issuer_name_hash = sqlc.arg(issuer_name_hash)
  AND cid.issuer_key_hash = sqlc.arg(issuer_key_hash)
  AND cid.serial_number = sqlc.arg(serial_number)
LIMIT 1;

-- name: GetOCSPStatusByIssuerSerial :one
-- Issuer+serial fallback for certificates without a certificate_ids row and
-- for serial-only revocations of certificates we never issued. The serial is
-- matched both as normalized numeric (functional index on revocation_info)
-- and as the canonical display text (unique index prefix on
-- revocation_info / serial_display index on certificates). Issuer matches the
-- effective issuer certificate or the (authority, key) pair. Rows already
-- revoked win ties so a revocation of a duplicated serial is not masked by a
-- good sibling.
SELECT v.*
FROM ocsp_certificate_status v
WHERE (v.serial_number = sqlc.narg(serial_number)::numeric
       OR v.serial_display = sqlc.narg(serial_display))
  AND (
       (sqlc.narg(issuer_certificate_id)::uuid IS NOT NULL
        AND v.issuer_certificate_id = sqlc.narg(issuer_certificate_id)::uuid)
    OR (v.issued_by_certificate_authority_id = sqlc.narg(certificate_authority_id)::uuid
        AND v.issuer_key_id = sqlc.narg(issuer_key_id)::uuid)
  )
ORDER BY (v.status = 'revoked') DESC, v.status_updated_at DESC, v.certificate_id
LIMIT 1;

-- name: SelectOCSPIssuerCandidates :many
-- Every certificate that may appear as an OCSP issuer: all generations of all
-- certificate-authority certificates (optionally scoped). Callers match issuer
-- name/key hashes against these to resolve a request CertID's issuer.
SELECT
    cac.certificate_authority_id,
    cac.certificate_id,
    cac.key_id,
    cac.alternative_key_id,
    cac.generation,
    cac.activated_at,
    cac.retired_at,
    c.format,
    c.data
FROM certificate_authority_certificates cac
JOIN certificates c ON c.id = cac.certificate_id
WHERE sqlc.narg(certificate_authority_ids)::uuid[] IS NULL
   OR cac.certificate_authority_id = ANY(sqlc.narg(certificate_authority_ids)::uuid[])
ORDER BY cac.certificate_authority_id, cac.generation DESC NULLS LAST;

-- name: LeaseDuePreproduction :many
WITH due AS (
    SELECT w.protocol_name, w.certificate_id
    FROM ocsp_preproduction_work w
    WHERE w.protocol_name = sqlc.arg(protocol_name)
      AND w.due_at <= sqlc.arg(now)
      AND (w.lease_until IS NULL OR w.lease_until < sqlc.arg(now))
      AND EXISTS (
          SELECT 1 FROM ocsp_certificate_status v WHERE v.certificate_id = w.certificate_id
      )
    ORDER BY w.priority DESC, w.due_at ASC, w.certificate_id ASC
    LIMIT sqlc.arg(limit_count)::int
    FOR UPDATE SKIP LOCKED
), leased AS (
    UPDATE ocsp_preproduction_work w
    SET lease_token = sqlc.arg(lease_token)::text,
        lease_until = sqlc.arg(lease_until),
        attempts = attempts + 1,
        updated_at = NOW()
    FROM due
    WHERE w.protocol_name = due.protocol_name
      AND w.certificate_id = due.certificate_id
    RETURNING w.protocol_name, w.certificate_id, w.priority, w.due_at
)
SELECT
    l.protocol_name,
    l.certificate_id,
    sqlc.arg(lease_token)::text AS lease_token,
    v.status_updated_at,
    v.issued_by_certificate_authority_id,
    v.issuer_certificate_id,
    v.issuer_certificate_format,
    v.issuer_certificate_data,
    v.issuer_key_id,
    v.certificate_format,
    v.certificate_data,
    v.serial_number,
    v.serial_display,
    v.status,
    v.revoked_at,
    v.revocation_reason,
    v.not_before,
    v.not_after,
    v.crl_number,
    v.crl_this_update
FROM leased l
INNER JOIN ocsp_certificate_status v ON v.certificate_id = l.certificate_id
ORDER BY l.priority DESC, l.due_at ASC, l.certificate_id ASC;

-- name: DeletePreproductionWork :exec
DELETE FROM ocsp_preproduction_work
WHERE protocol_name = sqlc.arg(protocol_name)
  AND certificate_id = sqlc.arg(certificate_id)
  AND lease_token = sqlc.arg(lease_token)::text;

-- name: CompletePreproduction :exec
UPDATE ocsp_preproduction_work
SET priority = sqlc.arg(priority),
    due_at = sqlc.arg(next_due),
    lease_token = NULL,
    lease_until = NULL,
    last_error = NULL,
    updated_at = NOW()
WHERE protocol_name = sqlc.arg(protocol_name)
  AND certificate_id = sqlc.arg(certificate_id)
  AND lease_token = sqlc.arg(lease_token)::text;

-- name: FailPreproduction :exec
UPDATE ocsp_preproduction_work
SET due_at = sqlc.arg(retry_at),
    lease_token = NULL,
    lease_until = NULL,
    last_error = LEFT(sqlc.arg(last_error)::text, 4000),
    updated_at = NOW()
WHERE protocol_name = sqlc.arg(protocol_name)
  AND certificate_id = sqlc.arg(certificate_id)
  AND lease_token = sqlc.arg(lease_token)::text;

-- name: GetResponderBinding :one
SELECT
    protocol_name,
    issuing_certificate_authority_id,
    issuer_certificate_id,
    responder_key_id,
    responder_certificate_der,
    responder_certificate_chain_der,
    not_before,
    not_after
FROM ocsp_responder_bindings
WHERE protocol_name = sqlc.arg(protocol_name)
  AND issuer_certificate_id = sqlc.arg(issuer_certificate_id);

-- name: UpsertResponderBinding :exec
INSERT INTO ocsp_responder_bindings (
    protocol_name,
    issuing_certificate_authority_id,
    issuer_certificate_id,
    responder_key_id,
    responder_certificate_der,
    responder_certificate_chain_der,
    not_before,
    not_after,
    updated_at
) VALUES (
    sqlc.arg(protocol_name),
    sqlc.arg(issuing_certificate_authority_id),
    sqlc.arg(issuer_certificate_id),
    sqlc.arg(responder_key_id),
    sqlc.arg(responder_certificate_der),
    sqlc.arg(responder_certificate_chain_der),
    sqlc.arg(not_before),
    sqlc.arg(not_after),
    NOW()
)
ON CONFLICT (tenant_id, protocol_name, issuer_certificate_id) DO UPDATE SET
    issuing_certificate_authority_id = EXCLUDED.issuing_certificate_authority_id,
    responder_key_id = EXCLUDED.responder_key_id,
    responder_certificate_der = EXCLUDED.responder_certificate_der,
    responder_certificate_chain_der = EXCLUDED.responder_certificate_chain_der,
    not_before = EXCLUDED.not_before,
    not_after = EXCLUDED.not_after,
    updated_at = NOW();
