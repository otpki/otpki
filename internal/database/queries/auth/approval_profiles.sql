-- name: InsertApprovalProfile :one
WITH inserted_profile AS (
    INSERT INTO approval_profiles
    (
        name,
        description,
        num_approvals_required
    )
    VALUES ($1, $2, $3) RETURNING id
),
ins_roles AS (
    INSERT INTO approval_profile_roles (approval_profile_id, role_id)
    SELECT inserted_profile.id, unnest(sqlc.arg('approver_role_ids')::uuid[])
    FROM inserted_profile
),
ins_groups AS (
    INSERT INTO approval_profile_groups (approval_profile_id, group_id)
    SELECT inserted_profile.id, unnest(sqlc.arg('approver_group_ids')::uuid[])
    FROM inserted_profile
),
ins_users AS (
    INSERT INTO approval_profile_users (approval_profile_id, user_id)
    SELECT inserted_profile.id, unnest(sqlc.arg('approver_user_ids')::uuid[])
    FROM inserted_profile
)
SELECT id FROM inserted_profile;

-- name: SelectApprovalProfile :one
SELECT
    sqlc.embed(ap),
    COALESCE(ARRAY_AGG(DISTINCT apr.role_id) FILTER (WHERE apr.role_id IS NOT NULL), '{}')::uuid[] AS approver_role_ids,
    COALESCE(ARRAY_AGG(DISTINCT apg.group_id) FILTER (WHERE apg.group_id IS NOT NULL), '{}')::uuid[] AS approver_group_ids,
    COALESCE(ARRAY_AGG(DISTINCT apu.user_id) FILTER (WHERE apu.user_id IS NOT NULL), '{}')::uuid[] AS approver_user_ids
FROM approval_profiles ap
LEFT JOIN approval_profile_roles apr ON ap.id = apr.approval_profile_id
LEFT JOIN approval_profile_groups apg ON ap.id = apg.approval_profile_id
LEFT JOIN approval_profile_users apu ON ap.id = apu.approval_profile_id
WHERE ap.id = $1
GROUP BY ap.id;

-- name: SelectManyApprovalProfiles :many
SELECT
    sqlc.embed(ap),
    COALESCE(ARRAY_AGG(DISTINCT apr.role_id) FILTER (WHERE apr.role_id IS NOT NULL), '{}')::uuid[] AS approver_role_ids,
    COALESCE(ARRAY_AGG(DISTINCT apg.group_id) FILTER (WHERE apg.group_id IS NOT NULL), '{}')::uuid[] AS approver_group_ids,
    COALESCE(ARRAY_AGG(DISTINCT apu.user_id) FILTER (WHERE apu.user_id IS NOT NULL), '{}')::uuid[] AS approver_user_ids
FROM approval_profiles ap
LEFT JOIN approval_profile_roles apr ON ap.id = apr.approval_profile_id
LEFT JOIN approval_profile_groups apg ON ap.id = apg.approval_profile_id
LEFT JOIN approval_profile_users apu ON ap.id = apu.approval_profile_id
WHERE ap.id = ANY(sqlc.arg(ids)::uuid[])
GROUP BY ap.id;

-- name: UpdateApprovalProfile :one
WITH updated_profile AS (
    UPDATE approval_profiles
    SET
        updated_at = NOW(),
        name = CASE
            WHEN sqlc.narg(field_mask)::jsonb ? 'name' THEN sqlc.narg(name)
            ELSE name
        END,
        description = CASE
            WHEN sqlc.narg(field_mask)::jsonb ? 'description' THEN sqlc.narg(description)
            ELSE description
        END,
        num_approvals_required = CASE
            WHEN sqlc.narg(field_mask)::jsonb ? 'num_approvals_required' THEN sqlc.narg(num_approvals_required)
            ELSE num_approvals_required
        END
    WHERE approval_profiles.id = $1
    RETURNING id
),
-- Sync Junction Tables
del_roles AS (
    DELETE FROM approval_profile_roles j
    USING updated_profile up
    WHERE j.approval_profile_id = up.id
      AND sqlc.narg('field_mask')::jsonb ? 'approver_role_ids'
    RETURNING 1
),
ins_roles AS (
    INSERT INTO approval_profile_roles (approval_profile_id, role_id)
    SELECT up.id, r.role_id
    FROM updated_profile up
    CROSS JOIN LATERAL unnest(sqlc.arg('approver_role_ids')::uuid[]) AS r(role_id)
    CROSS JOIN (SELECT count(*) FROM del_roles) _del
    WHERE sqlc.narg('field_mask')::jsonb ? 'approver_role_ids'
    ON CONFLICT DO NOTHING
),
del_groups AS (
    DELETE FROM approval_profile_groups j
    USING updated_profile up
    WHERE j.approval_profile_id = up.id
      AND sqlc.narg('field_mask')::jsonb ? 'approver_group_ids'
    RETURNING 1
),
ins_groups AS (
    INSERT INTO approval_profile_groups (approval_profile_id, group_id)
    SELECT up.id, g.group_id
    FROM updated_profile up
    CROSS JOIN LATERAL unnest(sqlc.arg('approver_group_ids')::uuid[]) AS g(group_id)
    CROSS JOIN (SELECT count(*) FROM del_groups) _del
    WHERE sqlc.narg('field_mask')::jsonb ? 'approver_group_ids'
    ON CONFLICT DO NOTHING
),
del_users AS (
    DELETE FROM approval_profile_users j
    USING updated_profile up
    WHERE j.approval_profile_id = up.id
      AND sqlc.narg('field_mask')::jsonb ? 'approver_user_ids'
    RETURNING 1
),
ins_users AS (
    INSERT INTO approval_profile_users (approval_profile_id, user_id)
    SELECT up.id, u.user_id
    FROM updated_profile up
    CROSS JOIN LATERAL unnest(sqlc.arg('approver_user_ids')::uuid[]) AS u(user_id)
    CROSS JOIN (SELECT count(*) FROM del_users) _del
    WHERE sqlc.narg('field_mask')::jsonb ? 'approver_user_ids'
    ON CONFLICT DO NOTHING
)
SELECT * FROM approval_profiles WHERE approval_profiles.id = $1;

-- name: DeleteApprovalProfile :exec
DELETE FROM approval_profiles WHERE id = $1;


-- name: MassInsertApprovalProfilesBatch :copyfrom
INSERT INTO approval_profiles (
    id,
    created_at,
    
    name,
    description,
    num_approvals_required
) VALUES (
  $1, $2, $3, $4, $5
);

-- name: MassInsertApprovalProfileRolesBatch :copyfrom
INSERT INTO approval_profile_roles (
    approval_profile_id,
    role_id
) VALUES (
  $1, $2
);

