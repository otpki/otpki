-- name: InsertACMEOrder :one
INSERT INTO acme_orders
    (
     account_id,
     status,
     expires_at,
     not_before,
     not_after,
     replaces_order_id
    )
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: SelectACMEOrderByIDAndAccountID :one
SELECT * FROM acme_orders WHERE id = $1 AND account_id = $2;

-- name: SelectACMEOrdersByAccountID :many
SELECT *
FROM acme_orders
WHERE account_id = sqlc.arg(account_id)
  AND status != sqlc.arg(invalid_status)
  AND (expires_at IS NULL OR expires_at > NOW());

-- name: ACMEAccountIssuedCertificate :one
SELECT EXISTS (
    SELECT 1
    FROM acme_orders ao
    INNER JOIN certificates c
        ON c.data = ao.certificate_der
    WHERE ao.account_id = sqlc.arg(account_id)
      AND c.id = sqlc.arg(certificate_id)
);

-- CONCURRENCY-SPECIFIC QUERIES

-- name: SelectACMEOrderByIDAndAccountIDForUpdate :one
SELECT * FROM acme_orders
WHERE id = $1 AND account_id = $2
FOR UPDATE;

-- name: SelectACMEOrderByARIIdentifier :one
SELECT * FROM acme_orders
WHERE ari_identifier = sqlc.arg(ari_identifier);

-- name: SelectACMEOrderByARIIdentifierForUpdate :one
SELECT * FROM acme_orders
WHERE ari_identifier = sqlc.arg(ari_identifier)
FOR UPDATE;

-- name: SelectActiveACMEReplacementOrder :one
SELECT * FROM acme_orders
WHERE replaces_order_id = sqlc.arg(replaces_order_id)
  AND status <> sqlc.arg(invalid_status);

-- name: ACMEOrdersShareIdentifierForAccount :one
SELECT EXISTS (
    SELECT 1
    FROM acme_order_authorizations AS predecessor_link
    INNER JOIN acme_authorizations AS predecessor_authz
        ON predecessor_authz.id = predecessor_link.authorization_id
    INNER JOIN acme_order_authorizations AS replacement_link
        ON replacement_link.order_id = sqlc.arg(replacement_order_id)
    INNER JOIN acme_authorizations AS replacement_authz
        ON replacement_authz.id = replacement_link.authorization_id
    WHERE predecessor_link.order_id = sqlc.arg(predecessor_order_id)
      AND predecessor_authz.account_id = sqlc.arg(account_id)
      AND replacement_authz.account_id = sqlc.arg(account_id)
      AND predecessor_authz.identifier_type = replacement_authz.identifier_type
      AND predecessor_authz.identifier_value = replacement_authz.identifier_value
      AND predecessor_authz.wildcard = replacement_authz.wildcard
);

-- name: SelectACMEOrdersForARIBackfill :many
SELECT id, certificate_der
FROM acme_orders
WHERE certificate_der IS NOT NULL
  AND ari_identifier IS NULL
  AND id > sqlc.arg(after_id)
ORDER BY id
LIMIT sqlc.arg(limit_count)::int
FOR UPDATE SKIP LOCKED;

-- name: SetACMEOrderARIIdentifierIfUnset :execrows
UPDATE acme_orders
SET
    updated_at = NOW(),
    ari_identifier = sqlc.arg(ari_identifier)
WHERE id = sqlc.arg(id)
  AND certificate_der IS NOT NULL
  AND ari_identifier IS NULL;

-- name: BeginACMEOrderProcessing :one
UPDATE acme_orders
SET
    updated_at = NOW(),
    status = sqlc.arg(processing_status),
    error_json = NULL,
    enrollment_request_id = NULL
WHERE id = sqlc.arg(id)
  AND account_id = sqlc.arg(account_id)
  AND status = sqlc.arg(ready_status)
  AND (expires_at IS NULL OR expires_at > NOW())
RETURNING *;

-- name: SetACMEOrderEnrollmentRequest :one
UPDATE acme_orders
SET
    updated_at = NOW(),
    enrollment_request_id = sqlc.arg(enrollment_request_id)
WHERE id = sqlc.arg(id)
  AND account_id = sqlc.arg(account_id)
  AND status = sqlc.arg(processing_status)
RETURNING *;

-- name: CompleteACMEOrderProcessing :one
UPDATE acme_orders
SET
    updated_at = NOW(),
    status = sqlc.arg(valid_status),
    certificate_der = sqlc.arg(certificate_der),
    certificate_chain_der = sqlc.arg(certificate_chain_der),
    ari_identifier = sqlc.narg(ari_identifier),
    error_json = NULL
WHERE id = sqlc.arg(id)
  AND account_id = sqlc.arg(account_id)
  AND status = sqlc.arg(processing_status)
RETURNING *;

-- name: FailACMEOrderProcessing :one
UPDATE acme_orders
SET
    updated_at = NOW(),
    status = sqlc.arg(invalid_status),
    error_json = sqlc.arg(error_json)
WHERE id = sqlc.arg(id)
  AND account_id = sqlc.arg(account_id)
  AND status = sqlc.arg(processing_status)
RETURNING *;

-- name: InvalidatePendingACMEOrdersByAccountID :exec
UPDATE acme_orders
SET
    updated_at = NOW(),
    status = sqlc.arg(invalid_status)
WHERE account_id = sqlc.arg(account_id)
  AND status IN (
      sqlc.arg(pending_status),
      sqlc.arg(ready_status),
      sqlc.arg(processing_status)
  );

-- name: InvalidateACMEOrderByIDAndAccountID :execrows
UPDATE acme_orders
SET
    updated_at = NOW(),
    status = sqlc.arg(invalid_status)
WHERE id = sqlc.arg(id)
  AND account_id = sqlc.arg(account_id)
  AND status IN (
      sqlc.arg(pending_status),
      sqlc.arg(ready_status),
      sqlc.arg(processing_status)
  );

-- name: ReconcileACMEOrderByIDAndAccountID :one
WITH authorization_state AS (
    SELECT
        COUNT(*) > 0 AS has_authorizations,
        COALESCE(BOOL_AND(authz.status = sqlc.arg(valid_authorization_status)::INTEGER), FALSE) AS all_valid,
        COALESCE(BOOL_OR(authz.status IN (
            sqlc.arg(invalid_authorization_status)::INTEGER,
            sqlc.arg(deactivated_authorization_status)::INTEGER,
            sqlc.arg(expired_authorization_status)::INTEGER,
            sqlc.arg(revoked_authorization_status)::INTEGER
        )), FALSE) AS has_terminal_failure
    FROM acme_order_authorizations AS order_authz
    INNER JOIN acme_authorizations AS authz
        ON authz.id = order_authz.authorization_id
    WHERE order_authz.order_id = sqlc.arg(id)
      AND authz.account_id = sqlc.arg(account_id)
), desired_state AS (
    SELECT
        orders.id,
        CASE
            WHEN orders.expires_at IS NOT NULL AND orders.expires_at <= NOW()
                THEN sqlc.arg(invalid_status)::INTEGER
            WHEN authorization_state.has_terminal_failure
                THEN sqlc.arg(invalid_status)::INTEGER
            WHEN authorization_state.has_authorizations AND authorization_state.all_valid
                THEN sqlc.arg(ready_status)::INTEGER
            ELSE sqlc.arg(pending_status)::INTEGER
        END AS status
    FROM acme_orders AS orders
    CROSS JOIN authorization_state
    WHERE orders.id = sqlc.arg(id)
      AND orders.account_id = sqlc.arg(account_id)
      AND orders.status IN (
          sqlc.arg(pending_status)::INTEGER,
          sqlc.arg(ready_status)::INTEGER
      )
)
UPDATE acme_orders AS orders
SET
    updated_at = NOW(),
    status = desired_state.status
FROM desired_state
WHERE orders.id = desired_state.id
  AND orders.status IS DISTINCT FROM desired_state.status
RETURNING orders.*;
