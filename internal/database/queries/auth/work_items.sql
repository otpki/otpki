-- name: InsertWorkItem :one
INSERT INTO work_items (approval_profile_id, resource_type, resource_id, pending_data, description, status)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id;

-- name: SelectWorkItem :one
SELECT
    sqlc.embed(wi),
    ap.num_approvals_required
FROM work_items wi
JOIN approval_profiles ap ON wi.approval_profile_id = ap.id
WHERE wi.id = $1;

-- name: SelectWorkItemsByResourceAndStatus :many
SELECT
    sqlc.embed(wi),
    ap.num_approvals_required
FROM work_items wi
JOIN approval_profiles ap ON wi.approval_profile_id = ap.id
WHERE wi.resource_type = $1 AND wi.resource_id = $2 AND wi.status = $3
ORDER BY wi.created_at ASC, wi.id ASC;

-- name: SelectWorkItemApprovals :many
SELECT tenant_id, work_item_id, user_id, username, created_at
FROM work_item_approvals
WHERE work_item_id = $1;

-- name: InsertWorkItemApproval :exec
INSERT INTO work_item_approvals (work_item_id, user_id, username)
VALUES ($1, $2, $3);

-- name: CountWorkItemApprovals :one
SELECT COUNT(*)::bigint FROM work_item_approvals WHERE work_item_id = $1;

-- name: UpdateWorkItemStatus :exec
UPDATE work_items SET status = $2, updated_at = NOW() WHERE id = $1;

-- name: UpdateWorkItemStatusAndReason :exec
UPDATE work_items SET status = $2, status_reason = $3, updated_at = NOW() WHERE id = $1;

-- name: UpdateWorkItemPendingData :exec
UPDATE work_items SET pending_data = $2, updated_at = NOW() WHERE id = $1;

-- name: DeleteWorkItemApprovals :exec
DELETE FROM work_item_approvals WHERE work_item_id = $1;

-- name: CountWorkItemsByResourceAndStatus :one
SELECT COUNT(*)::bigint FROM work_items
WHERE resource_type = $1 AND resource_id = $2 AND status = $3;

-- name: DeleteWorkItem :exec
DELETE FROM work_items WHERE id = $1;
