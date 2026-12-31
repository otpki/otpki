create table task_logs
(
    tenant_id    otpki_tenant_id references otpki_installations (tenant_id),
    id           text        not null,

    created_at   timestamptz not null default now(),
    updated_at   timestamptz not null default now(),

    task_type    text        not null,
    queue        text        not null,
    state        integer     not null,

    payload      text        null,
    result       text        null,
    last_err     text        null,
    retried      integer     not null default 0,
    max_retries  integer     not null default 0,

    next_run_at  timestamptz null,
    completed_at timestamptz null,

    primary key (tenant_id, id)
);
create index on task_logs (tenant_id, queue);
create index on task_logs (tenant_id, state);
create index on task_logs (tenant_id, task_type);
create index on task_logs (tenant_id, next_run_at);
create index on task_logs (tenant_id, completed_at);
