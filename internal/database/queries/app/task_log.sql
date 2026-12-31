-- name: UpsertTaskLogEnqueue :exec
INSERT INTO task_logs (
    id,
    task_type,
    queue,
    state,
    payload,
    max_retries,
    next_run_at
) VALUES (
    sqlc.arg(id),
    sqlc.arg(task_type),
    sqlc.arg(queue),
    sqlc.arg(state),
    sqlc.narg(payload),
    sqlc.arg(max_retries),
    sqlc.narg(next_run_at)
)
ON CONFLICT (tenant_id, id) DO UPDATE SET
    state       = EXCLUDED.state,
    queue       = EXCLUDED.queue,
    next_run_at = EXCLUDED.next_run_at,
    updated_at  = NOW();

-- name: UpsertTaskLogRun :exec
INSERT INTO task_logs (
    id,
    task_type,
    queue,
    state,
    payload,
    result,
    last_err,
    retried,
    max_retries,
    next_run_at,
    completed_at
) VALUES (
    sqlc.arg(id),
    sqlc.arg(task_type),
    sqlc.arg(queue),
    sqlc.arg(state),
    sqlc.narg(payload),
    sqlc.narg(result),
    sqlc.narg(last_err),
    sqlc.arg(retried),
    sqlc.arg(max_retries),
    sqlc.narg(next_run_at),
    sqlc.narg(completed_at)
)
ON CONFLICT (tenant_id, id) DO UPDATE SET
    state        = EXCLUDED.state,
    result       = COALESCE(EXCLUDED.result, task_logs.result),
    last_err     = EXCLUDED.last_err,
    retried      = EXCLUDED.retried,
    next_run_at  = EXCLUDED.next_run_at,
    completed_at = EXCLUDED.completed_at,
    updated_at   = NOW();

-- name: ListTaskLogQueues :many
SELECT DISTINCT queue
FROM task_logs
ORDER BY queue;

-- name: GetTaskLogQueueStats :one
SELECT
    queue,
    COUNT(*) FILTER (WHERE state = 2) AS pending_count,
    COUNT(*) FILTER (WHERE state = 1) AS active_count,
    COUNT(*) FILTER (WHERE state = 3) AS scheduled_count,
    COUNT(*) FILTER (WHERE state = 4) AS retry_count,
    COUNT(*) FILTER (WHERE state = 5) AS archived_count,
    COUNT(*) FILTER (WHERE state = 6) AS completed_count
FROM task_logs
WHERE queue = sqlc.arg(queue)
GROUP BY queue;
