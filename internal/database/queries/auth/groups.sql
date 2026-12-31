-- name: InsertGroup :one
INSERT INTO groups
(
    name,
    description
)
VALUES ($1, $2) RETURNING id;

-- name: UpdateGroup :one
UPDATE groups
SET
    updated_at = NOW(),
    name = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'name' THEN sqlc.narg(name)
        ELSE name
    END,
    description = CASE
        WHEN sqlc.narg(field_mask)::jsonb ? 'description' THEN sqlc.narg(description)
        ELSE description
    END
WHERE id = $1
RETURNING *;

-- name: SelectGroup :one
SELECT * FROM groups WHERE id = $1;

-- name: SelectManyGroups :many
SELECT * FROM groups WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- name: DeleteGroup :exec
DELETE FROM groups WHERE id = $1;