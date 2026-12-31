-- name: InsertUser :one
WITH inserted_user AS (
    INSERT INTO users (
        username,
        first_name,
        last_name,
        email,
        description,
        disabled,
        is_system_user,
        oidc_issuer,
        oidc_subject
    ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9
    ) RETURNING id
),
ins_groups AS (
    INSERT INTO users_groups (user_id, group_id)
    SELECT inserted_user.id, unnest(sqlc.arg('groups')::uuid[])
    FROM inserted_user
),
ins_roles AS (
    INSERT INTO users_roles (user_id, role_id)
    SELECT inserted_user.id, unnest(sqlc.arg('roles')::uuid[])
    FROM inserted_user
)
SELECT id FROM inserted_user;

-- name: DeleteUser :exec
DELETE FROM users WHERE id = $1;

-- name: SelectUser :one
SELECT
    sqlc.embed(u),
    -- group unique CA IDs, filter out nulls from the LEFT JOIN, and return empty array if none found
    COALESCE(ARRAY_AGG(DISTINCT ug.group_id) FILTER (WHERE ug.group_id IS NOT NULL), '{}')::uuid[] AS groups,
    COALESCE(ARRAY_AGG(DISTINCT ur.role_id) FILTER (WHERE ur.role_id IS NOT NULL), '{}')::uuid[] AS roles
FROM users u
LEFT JOIN users_groups ug ON u.id = ug.user_id
LEFT JOIN users_roles ur ON u.id = ur.user_id
WHERE u.id = $1
GROUP BY u.id;

-- name: SelectUserByUsername :one
SELECT
    sqlc.embed(u),
    -- group unique CA IDs, filter out nulls from the LEFT JOIN, and return empty array if none found
    COALESCE(ARRAY_AGG(DISTINCT ug.group_id) FILTER (WHERE ug.group_id IS NOT NULL), '{}')::uuid[] AS groups,
    COALESCE(ARRAY_AGG(DISTINCT ur.role_id) FILTER (WHERE ur.role_id IS NOT NULL), '{}')::uuid[] AS roles
FROM users u
LEFT JOIN users_groups ug ON u.id = ug.user_id
LEFT JOIN users_roles ur ON u.id = ur.user_id
WHERE u.username = $1
GROUP BY u.id;

-- name: SelectUserByOIDCSubjectAndIssuer :one
SELECT
    sqlc.embed(u),
    -- group unique CA IDs, filter out nulls from the LEFT JOIN, and return empty array if none found
    COALESCE(ARRAY_AGG(DISTINCT ug.group_id) FILTER (WHERE ug.group_id IS NOT NULL), '{}')::uuid[] AS groups,
    COALESCE(ARRAY_AGG(DISTINCT ur.role_id) FILTER (WHERE ur.role_id IS NOT NULL), '{}')::uuid[] AS roles
FROM users u
LEFT JOIN users_groups ug ON u.id = ug.user_id
LEFT JOIN users_roles ur ON u.id = ur.user_id
WHERE u.oidc_subject = $1 AND u.oidc_issuer = $2
GROUP BY u.id;

-- name: UpdateUser :one
WITH updated_user AS (
    UPDATE users
    SET
        updated_at = NOW(),
        username = CASE
            WHEN sqlc.narg(field_mask)::jsonb ? 'username' THEN sqlc.narg(username)
            ELSE username
        END,
        first_name = CASE
            WHEN sqlc.narg(field_mask)::jsonb ? 'first_name' THEN sqlc.narg(first_name)
            ELSE first_name
        END,
        last_name = CASE
            WHEN sqlc.narg(field_mask)::jsonb ? 'last_name' THEN sqlc.narg(last_name)
            ELSE last_name
        END,
        email = CASE
            WHEN sqlc.narg(field_mask)::jsonb ? 'email' THEN sqlc.narg(email)
            ELSE email
        END,
        description = CASE
            WHEN sqlc.narg(field_mask)::jsonb ? 'description' THEN sqlc.narg(description)
            ELSE description
        END,
        disabled = CASE
            WHEN sqlc.narg(field_mask)::jsonb ? 'disabled' THEN sqlc.narg(disabled)
            ELSE disabled
        END,
        oidc_issuer = CASE
            WHEN sqlc.narg(field_mask)::jsonb ? 'oidc_issuer' THEN sqlc.narg(oidc_issuer)
            ELSE oidc_issuer
        END,
        oidc_subject = CASE
            WHEN sqlc.narg(field_mask)::jsonb ? 'oidc_subject' THEN sqlc.narg(oidc_subject)
            ELSE oidc_subject
        END
    WHERE users.id = $1
    RETURNING id
),
-- Sync Junction Tables
del_groups AS (
  DELETE FROM users_groups j
  USING updated_user up
  WHERE j.user_id = up.id
    AND sqlc.narg('field_mask')::jsonb ? 'groups'
  RETURNING 1
),
ins_groups AS (
  INSERT INTO users_groups (user_id, group_id)
  SELECT up.id, r.group_id
  FROM updated_user up
  CROSS JOIN LATERAL unnest(sqlc.arg('groups')::uuid[]) AS r(group_id)
  CROSS JOIN (SELECT count(*) FROM del_groups) _del  -- forces del_groups first
  WHERE sqlc.narg('field_mask')::jsonb ? 'groups'
  ON CONFLICT DO NOTHING
),
del_roles AS (
  DELETE FROM users_roles j
  USING updated_user up
  WHERE j.user_id = up.id
    AND sqlc.narg('field_mask')::jsonb ? 'roles'
  RETURNING 1
),
ins_roles AS (
  INSERT INTO users_roles (user_id, role_id)
  SELECT up.id, r.role_id
  FROM updated_user up
  CROSS JOIN LATERAL unnest(sqlc.arg('roles')::uuid[]) AS r(role_id)
  CROSS JOIN (SELECT count(*) FROM del_roles) _del  -- forces del_roles first
  WHERE sqlc.narg('field_mask')::jsonb ? 'roles'
  ON CONFLICT DO NOTHING
)
-- Return the final updated profile
SELECT * FROM users WHERE users.id = $1;