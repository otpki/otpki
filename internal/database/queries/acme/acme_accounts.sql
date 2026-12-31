-- name: InsertACMEAccount :one
INSERT INTO acme_accounts
    (
     status,
     contacts,
     tos_agreed,
     jwk_json,
     jwk_hash
    )
VALUES ($1, $2, $3, $4, $5)
RETURNING id;

-- name: SelectACMEAccountByJWK :one
SELECT * FROM acme_accounts WHERE jwk_hash = $1;

-- name: SelectACMEAccount :one
SELECT * FROM acme_accounts WHERE id = $1;

-- name: UpdateACMEAccount :one
UPDATE acme_accounts
SET
    updated_at = NOW(),
    status = COALESCE(sqlc.narg(status), status),
    contacts = COALESCE(sqlc.narg(contacts), contacts)
WHERE id = $1
RETURNING *;

-- name: UpdateACMEAccountKey :one
UPDATE acme_accounts
SET
    updated_at = NOW(),
    jwk_json = sqlc.arg(new_jwk_json),
    jwk_hash = sqlc.arg(new_jwk_hash)
WHERE id = sqlc.arg(id)
  AND jwk_hash = sqlc.arg(old_jwk_hash)
  AND status = sqlc.arg(valid_status)
RETURNING *;

-- CONCURRENCY-SPECIFIC QUERIES

-- name: SelectACMEAccountByIDForUpdate :one
SELECT * FROM acme_accounts
WHERE id = $1
FOR UPDATE;
