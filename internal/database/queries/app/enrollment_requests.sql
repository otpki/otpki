-- name: InsertEnrollmentRequest :one
INSERT INTO enrollment_requests (
    id,
    end_entity_id,
    status,
    certificate_id,
    work_item_id,
    request_format,
    request_data,
    protocol
) VALUES (
    sqlc.arg('id'),
    sqlc.arg('end_entity_id'),
    sqlc.arg('status'),
    sqlc.narg('certificate_id'),
    sqlc.narg('work_item_id'),
    sqlc.arg('request_format'),
    sqlc.arg('request_data'),
    sqlc.arg('protocol')
) RETURNING id;

-- name: SelectEnrollmentRequest :one
SELECT * FROM enrollment_requests WHERE id = $1;

-- name: SelectEnrollmentRequestByWorkItemID :one
SELECT * FROM enrollment_requests WHERE work_item_id = $1;

-- name: SelectEnrollmentRequestForUpdate :one
SELECT * FROM enrollment_requests WHERE id = $1 FOR UPDATE;

-- name: SelectEnrollmentRequestsByEndEntityID :many
SELECT * FROM enrollment_requests WHERE end_entity_id = $1 ORDER BY created_at;

-- name: SelectEnrollmentRequestsForExport :many
SELECT * FROM enrollment_requests ORDER BY created_at;

-- name: UpdateEnrollmentRequest :one
UPDATE enrollment_requests
SET
    updated_at = NOW(),
    status = CASE
        WHEN sqlc.narg('field_mask')::jsonb ? 'status' THEN sqlc.narg('status')
        ELSE status
    END,
    certificate_id = CASE
        WHEN sqlc.narg('field_mask')::jsonb ? 'certificate_id' THEN sqlc.narg('certificate_id')
        ELSE certificate_id
    END,
    work_item_id = CASE
        WHEN sqlc.narg('field_mask')::jsonb ? 'work_item_id' THEN sqlc.narg('work_item_id')
        ELSE work_item_id
    END
WHERE id = sqlc.arg('id')
RETURNING *;

-- name: LockEnrollmentApprovalApply :exec
SELECT pg_advisory_xact_lock(hashtextextended(sqlc.arg('work_item_id'), 0));

-- name: DeleteEnrollmentRequest :exec
DELETE FROM enrollment_requests WHERE id = $1;
