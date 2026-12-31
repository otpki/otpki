-- name: InsertClientCertIssuer :one
INSERT INTO client_cert_issuers (
    name,
    key_id,
    certificate
) VALUES (
    $1, $2, $3
) RETURNING id;

-- name: UpdateClientCertIssuer :exec
UPDATE client_cert_issuers
SET
    updated_at = NOW(),
    key_id = $2,
    certificate = $3
WHERE id = $1;

-- name: SelectClientCertIssuer :one
SELECT * FROM client_cert_issuers WHERE id = $1;

-- name: SelectClientCertIssuerByName :one
SELECT * FROM client_cert_issuers WHERE name = $1;

-- name: SelectClientCertIssuerList :many
SELECT * FROM client_cert_issuers ORDER BY created_at;

-- name: DeleteClientCertIssuer :exec
DELETE FROM client_cert_issuers WHERE id = $1;
