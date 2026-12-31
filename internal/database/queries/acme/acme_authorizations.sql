-- name: InsertACMEAuthorizations :one
INSERT INTO acme_authorizations
    (
     account_id,
     identifier_type,
     identifier_value,
     wildcard,
     validation_policy_hash,
     status,
     expires_at
    )
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING *;

-- name: SelectACMEAuthorizationsByOrderIDAndAccountID :many
SELECT authz.*
FROM acme_authorizations AS authz
INNER JOIN acme_order_authorizations AS order_authz
    ON order_authz.authorization_id = authz.id
INNER JOIN acme_orders AS orders
    ON orders.id = order_authz.order_id
WHERE order_authz.order_id = sqlc.arg(order_id)
  AND authz.account_id = sqlc.arg(account_id)
  AND orders.account_id = sqlc.arg(account_id)
ORDER BY order_authz.created_at, authz.id;

-- name: SelectACMEAuthorizationByIDAndAccountID :one
SELECT * FROM acme_authorizations WHERE id = $1 AND account_id = $2;

-- name: SelectACMEAuthorizationByIDAndAccountIDForUpdate :one
SELECT * FROM acme_authorizations
WHERE id = $1 AND account_id = $2
FOR UPDATE;

-- name: ClaimACMEAuthorizationValidationPolicy :execrows
UPDATE acme_authorizations
SET
    updated_at = NOW(),
    validation_policy_hash = sqlc.arg(validation_policy_hash)
WHERE id = sqlc.arg(id)
  AND account_id = sqlc.arg(account_id)
  AND status = sqlc.arg(pending_status)
  AND validation_policy_hash IS NULL;

-- name: SelectReusableACMEAuthorizationForUpdate :one
SELECT *
FROM acme_authorizations
WHERE account_id = sqlc.arg(account_id)
  AND identifier_type = sqlc.arg(identifier_type)
  AND identifier_value = sqlc.arg(identifier_value)
  AND wildcard = sqlc.arg(wildcard)
  AND validation_policy_hash = sqlc.arg(validation_policy_hash)
  AND status IN (sqlc.arg(pending_status), sqlc.arg(valid_status))
  AND (expires_at IS NULL OR expires_at > NOW())
  AND (
      NOT sqlc.arg(require_unlinked)::boolean
      OR NOT EXISTS (
          SELECT 1
          FROM acme_order_authorizations AS order_authz
          WHERE order_authz.authorization_id = acme_authorizations.id
      )
  )
ORDER BY
    (status = sqlc.arg(valid_status)) DESC,
    expires_at DESC NULLS FIRST,
    id
LIMIT 1
FOR UPDATE;

-- name: SelectValidACMEAuthorizationIdentifiersByAccountID :many
SELECT identifier_type, identifier_value, wildcard
FROM acme_authorizations
WHERE account_id = sqlc.arg(account_id)
  AND status = sqlc.arg(valid_status)
  AND (expires_at IS NULL OR expires_at > NOW());

-- name: UpdateACMEAuthorizationStatusConditional :execrows
UPDATE acme_authorizations
SET
    updated_at = NOW(),
    status = sqlc.arg(new_status)
WHERE id = $1
  AND status = sqlc.arg(old_status);

-- name: UpdateACMEAuthorizationAttestationConditional :execrows
UPDATE acme_authorizations
SET
    updated_at = NOW(),
    status = sqlc.arg(new_status),
    attested_key_fingerprint = sqlc.arg(attested_key_fingerprint),
    attestation_format = sqlc.arg(attestation_format)
WHERE id = sqlc.arg(id)
  AND account_id = sqlc.arg(account_id)
  AND status = sqlc.arg(old_status);

-- name: ExpireACMEAuthorizationsByOrderIDAndAccountID :exec
UPDATE acme_authorizations AS authz
SET
    updated_at = NOW(),
    status = sqlc.arg(expired_status)
WHERE authz.account_id = sqlc.arg(account_id)
  AND authz.expires_at IS NOT NULL
  AND authz.expires_at <= NOW()
  AND authz.status IN (sqlc.arg(pending_status), sqlc.arg(valid_status))
  AND EXISTS (
      SELECT 1
      FROM acme_order_authorizations AS order_authz
      INNER JOIN acme_orders AS orders ON orders.id = order_authz.order_id
      WHERE order_authz.authorization_id = authz.id
        AND order_authz.order_id = sqlc.arg(order_id)
        AND orders.account_id = sqlc.arg(account_id)
  );

-- name: ExpireACMEAuthorizationByIDAndAccountID :execrows
UPDATE acme_authorizations
SET
    updated_at = NOW(),
    status = sqlc.arg(expired_status)
WHERE id = sqlc.arg(id)
  AND account_id = sqlc.arg(account_id)
  AND expires_at IS NOT NULL
  AND expires_at <= NOW()
  AND status IN (sqlc.arg(pending_status), sqlc.arg(valid_status));

-- name: DeactivatePendingACMEAuthorizationsByAccountID :exec
UPDATE acme_authorizations
SET
    updated_at = NOW(),
    status = sqlc.arg(deactivated_status)
WHERE account_id = sqlc.arg(account_id)
  AND status = sqlc.arg(pending_status);
