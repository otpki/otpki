-- name: InsertRole :one
INSERT INTO roles
(
    name,
    description,
    system_role
)
VALUES ($1, $2, $3) RETURNING id;

-- name: BootstrapRoles :one
-- upsert keyed on id so restarts re-sync name/description/flags; a name taken
-- by a different-id row still raises 23505 and is handled by
-- ClaimBootstrapRoleByName in the caller
INSERT INTO roles
(
    id,
    name,
    description,
    system_role,
    source
)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (tenant_id, id) DO UPDATE
SET
    updated_at = NOW(),
    name = EXCLUDED.name,
    description = EXCLUDED.description,
    system_role = EXCLUDED.system_role,
    source = EXCLUDED.source
RETURNING id;

-- name: ClaimBootstrapRoleByName :one
-- converts a pre-existing role holding a reserved bootstrap name into the
-- system-managed role; the existing row id is kept (FK references may exist)
UPDATE roles
SET
    updated_at = NOW(),
    description = sqlc.arg(description),
    system_role = true,
    source = sqlc.arg(source)
WHERE name = sqlc.arg(name)
RETURNING id;

-- name: UpdateRole :one
UPDATE roles
SET
    updated_at = NOW(),
    name = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'name' THEN sqlc.narg(name)
        ELSE name
    END,
    description = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'description' THEN sqlc.narg(description)
        ELSE description
    END -- system role not updatable
WHERE id = $1
RETURNING *;

-- name: SelectRole :one
SELECT * FROM roles WHERE id = $1;

-- name: SelectManyRoles :many
SELECT * FROM roles WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- name: SelectManyRolesByNames :many
SELECT * FROM roles WHERE name = ANY(sqlc.arg(names)::text[]);

-- name: InsertManyRolesByNames :many
-- never creates system roles; system roles are provisioned via BootstrapRoles
WITH rows AS (
  SELECT
    n.name,
    d.description,
    o.source
  FROM unnest((sqlc.arg(names))::text[]) WITH ORDINALITY AS n(name, i)
  JOIN unnest((sqlc.arg(descriptions))::text[]) WITH ORDINALITY AS d(description, i) USING (i)
  JOIN unnest((sqlc.arg(sources))::integer[]) WITH ORDINALITY AS o(source, i) USING (i)
),
inserted AS (
  INSERT INTO roles (name, description, system_role, source)
  SELECT name, description, false, source
  FROM rows
  ON CONFLICT (tenant_id, name) DO NOTHING
  RETURNING *
)
SELECT * FROM inserted
UNION ALL
SELECT r.*
FROM roles r
JOIN rows ON r.name = rows.name
WHERE NOT EXISTS (
    SELECT 1
    FROM inserted i
    WHERE i.name = r.name
  );

-- name: DeleteRole :exec
DELETE FROM roles WHERE id = $1;

-- name: SelectRolePermissions :many
SELECT * FROM permissions WHERE role_id = $1;

-- name: InsertRolePermissions :exec
-- sqlc:ignore-generation
WITH deleted AS (
  DELETE FROM permissions
  WHERE role_id = $1
),
rows AS (
  SELECT
    a.is_allowed,
    r.resource_type,
    t.action_type,
    o.object_id,
    ov.object_id_valid
  FROM unnest((sqlc.arg(is_allowed))::bool[]) WITH ORDINALITY AS a(is_allowed, i)
  JOIN unnest((sqlc.arg(resource_type))::integer[]) WITH ORDINALITY AS r(resource_type, i) USING (i)
  JOIN unnest((sqlc.arg(action_type))::integer[]) WITH ORDINALITY AS t(action_type, i) USING (i)
  JOIN unnest((sqlc.arg(object_id))::uuid[]) WITH ORDINALITY AS o(object_id, i) USING (i)
  JOIN unnest((sqlc.arg(object_id_valid))::bool[]) WITH ORDINALITY AS ov(object_id_valid, i) USING (i)
)
INSERT INTO permissions (role_id, is_allowed, resource_type, action_type, object_id)
SELECT
  $1,
  is_allowed,
  resource_type,
  action_type,
  CASE WHEN object_id_valid THEN object_id ELSE NULL::uuid END
FROM rows;


-- name: MassInsertRolesBatch :copyfrom
INSERT INTO roles (
    id,
    created_at,

    name,
    description,
    system_role,
    source
) VALUES (
  $1, $2, $3, $4, $5, $6
);

-- name: MassInsertPermissionsBatch :copyfrom
INSERT INTO permissions (
    id,
    role_id,
    is_allowed,
    resource_type,
    action_type,
    object_id
) VALUES (
  $1, $2, $3, $4, $5, $6
);
