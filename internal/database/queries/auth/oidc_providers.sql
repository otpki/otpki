-- name: InsertOIDCProvider :one
INSERT INTO oidc_providers
(
    name,
    client_id,
    client_secret,
    issuer_url,
    backchannel_url,
    redirect_url,
    post_logout_url,
    scopes,
    max_skew,
    session_max_inactive,
    session_max_length,
    create_unknown_users,
    create_unknown_roles,
    x509_direct_grant_enabled,
    x509_cert_forward_header
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id;

-- name: UpdateOIDCProvider :one
UPDATE oidc_providers
SET
    updated_at = NOW(),
    name = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'name' THEN sqlc.narg(name)
        ELSE name
    END,
    client_id = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'client_id' THEN sqlc.narg(client_id)
        ELSE client_id
    END,
    client_secret = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'client_secret' THEN sqlc.narg(client_secret)
        ELSE client_secret
    END,
    issuer_url = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'issuer_url' THEN sqlc.narg(issuer_url)
        ELSE issuer_url
    END,
    backchannel_url = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'backchannel_url' THEN sqlc.narg(backchannel_url)
        ELSE backchannel_url
    END,
    redirect_url = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'redirect_url' THEN sqlc.narg(redirect_url)
        ELSE redirect_url
    END,
    post_logout_url = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'post_logout_url' THEN sqlc.narg(post_logout_url)
        ELSE post_logout_url
    END,
    scopes = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'scopes' THEN sqlc.narg(scopes)
        ELSE scopes
    END,
    max_skew = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'max_skew' THEN sqlc.narg(max_skew)
        ELSE max_skew
    END,
    session_max_inactive = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'session_max_inactive' THEN sqlc.narg(session_max_inactive)
        ELSE session_max_inactive
    END,
    session_max_length = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'session_max_length' THEN sqlc.narg(session_max_length)
        ELSE session_max_length
    END,
    create_unknown_users = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'create_unknown_users' THEN sqlc.narg(create_unknown_users)
        ELSE create_unknown_users
    END,
    create_unknown_roles = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'create_unknown_roles' THEN sqlc.narg(create_unknown_roles)
        ELSE create_unknown_roles
    END,
    x509_direct_grant_enabled = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'x509_direct_grant_enabled' THEN sqlc.narg(x509_direct_grant_enabled)
        ELSE x509_direct_grant_enabled
    END,
    x509_cert_forward_header = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'x509_cert_forward_header' THEN sqlc.narg(x509_cert_forward_header)
        ELSE x509_cert_forward_header
    END
WHERE id = $1
RETURNING *;

-- name: SelectOIDCProvider :one
SELECT * FROM oidc_providers WHERE id = $1;

-- name: SelectOIDCProviderByIssuer :one
SELECT * FROM oidc_providers WHERE issuer_url = $1;

-- name: SelectOIDCProviderByName :one
SELECT * FROM oidc_providers WHERE name = $1;

-- name: SelectOIDCProviderNames :many
SELECT name FROM oidc_providers WHERE tenant_id=$1 ORDER BY name;

-- name: DeleteOIDCProvider :exec
DELETE FROM oidc_providers WHERE id = $1;

