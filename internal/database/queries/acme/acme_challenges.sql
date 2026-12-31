-- name: InsertACMEChallenge :one
INSERT INTO acme_challenges
    (
     account_id,
     authorization_id,
     challenge_type,
     status,
     token
    )
VALUES ($1, $2, $3, $4, $5)
RETURNING id;

-- name: SelectACMEChallengesByAccountIDAndAuthorizationID :many
SELECT * FROM acme_challenges WHERE account_id = $1 AND authorization_id = $2;

-- name: SelectACMEChallengeByIDAndAccountID :one
SELECT * FROM acme_challenges WHERE id = $1 AND account_id = $2;

-- CONCURRENCY-SPECIFIC QUERIES

-- name: SelectACMEChallengeByIDAndAccountIDForUpdate :one
SELECT * FROM acme_challenges
WHERE id = $1 AND account_id = $2
FOR UPDATE;

-- name: UpdateACMEChallengeStatusConditional :execrows
UPDATE acme_challenges
SET
    updated_at = NOW(),
    status = sqlc.arg(new_status),
    validated_at = sqlc.narg(validated_at),
    error_json = sqlc.narg(error_json)
WHERE id = $1
  AND status = sqlc.arg(old_status);

-- name: InvalidatePendingACMEChallengesForExpiredAuthorizationsByOrderID :exec
UPDATE acme_challenges AS challenge
SET
    updated_at = NOW(),
    status = sqlc.arg(invalid_status)
FROM acme_authorizations AS authz
INNER JOIN acme_order_authorizations AS order_authz
    ON order_authz.authorization_id = authz.id
INNER JOIN acme_orders AS orders
    ON orders.id = order_authz.order_id
WHERE challenge.authorization_id = authz.id
  AND order_authz.order_id = sqlc.arg(order_id)
  AND authz.account_id = sqlc.arg(account_id)
  AND orders.account_id = sqlc.arg(account_id)
  AND authz.status = sqlc.arg(expired_status)
  AND challenge.status IN (sqlc.arg(pending_status), sqlc.arg(processing_status));

-- name: InvalidatePendingACMEChallengesForExpiredAuthorization :exec
UPDATE acme_challenges AS challenge
SET
    updated_at = NOW(),
    status = sqlc.arg(invalid_status)
FROM acme_authorizations AS authz
WHERE challenge.authorization_id = authz.id
  AND authz.id = sqlc.arg(authorization_id)
  AND authz.account_id = sqlc.arg(account_id)
  AND authz.status = sqlc.arg(expired_status)
  AND challenge.status IN (sqlc.arg(pending_status), sqlc.arg(processing_status));

-- name: InvalidatePendingACMEChallengesByAccountID :exec
UPDATE acme_challenges
SET
    updated_at = NOW(),
    status = sqlc.arg(invalid_status)
WHERE account_id = sqlc.arg(account_id)
  AND status IN (sqlc.arg(pending_status), sqlc.arg(processing_status));
