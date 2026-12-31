-- name: InsertPublisher :one
insert into publishers (name,
                        description,
                        publisher_type,
                        config_data)
values (sqlc.arg(name),
        sqlc.arg(description),
        sqlc.arg(publisher_type),
        sqlc.arg(config_data))
returning id;

-- name: SelectPublisher :one
select *
from publishers
where id = sqlc.arg(id);

-- name: UpdatePublisher :one
update publishers
set updated_at     = now(),
    name           = case when sqlc.narg(field_mask)::jsonb ? 'name' then sqlc.narg(name) else name end,
    description    = case when sqlc.narg(field_mask)::jsonb ? 'description' then sqlc.narg(description)
                          else description end,
    publisher_type = case when sqlc.narg(field_mask)::jsonb ? 'publisher_type' then sqlc.narg(publisher_type)
                          else publisher_type end,
    config_data    = case when sqlc.narg(field_mask)::jsonb ? 'config_data' then sqlc.narg(config_data)
                          else config_data end
where id = sqlc.arg(id)
returning *;

-- name: DeletePublisher :exec
delete
from publishers
where id = sqlc.arg(id);

-- name: MassInsertPublisherBatch :copyfrom
insert into publishers (id,
                        created_at,
                        name,
                        description,
                        publisher_type,
                        config_data)
values ($1, $2, $3, $4, $5, $6);

-- name: InsertPublisherOutbox :exec
insert into publisher_outbox(id, task_type, task_queue, payload)
values ($1::uuid, $2, $3, $4);

-- name: DrainPublisherOutbox :many
with pending as ( select id
                  from publisher_outbox
                  where available_at <= now()
                  order by available_at, id for update skip locked
                  limit 16 )
update publisher_outbox p
set available_at=now() + interval '60 seconds',
    lease_token=$1::uuid,
    attempts=attempts + 1
from pending
where p.id = pending.id
returning p.id::text,p.task_type,p.task_queue,p.payload;

-- name: DeletePublisherOutbox :exec
delete from publisher_outbox
where id = sqlc.arg(id)::uuid
  and lease_token = sqlc.arg(lease_token)::uuid;
