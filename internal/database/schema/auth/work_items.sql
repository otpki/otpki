-- atlas:import ../functions.sql
-- atlas:import approval_profiles.sql
-- atlas:import users.sql

create table work_items
(
    tenant_id           otpki_tenant_id references otpki_installations (tenant_id),
    id                  uuid primary key     default generate_uuid(),

    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now(),

    approval_profile_id uuid        not null,
    resource_type       integer     not null,
    resource_id         uuid        not null,
    pending_data        bytea       not null default ''::bytea,
    description         text        not null,
    status              integer     not null default 1, -- 1 = pending, 2 = approved, 3 = rejected, 4 = failed
    status_reason       text        not null default '',

    foreign key (tenant_id, approval_profile_id) references approval_profiles (tenant_id, id),
    unique (tenant_id, id)
);
create index on work_items (tenant_id, status);
create index on work_items (tenant_id, resource_type, resource_id, status);

-- Keep enrollment requests but clear their link when a work item is removed.
create function clear_work_item_references() returns trigger
    language plpgsql as
$fn$
begin
    update enrollment_requests
    set work_item_id = null
    where tenant_id = old.tenant_id and work_item_id = old.id;

    return old;
end
$fn$;

create trigger clear_work_item_references_before_delete
    before delete on work_items
    for each row execute function clear_work_item_references();

create table work_item_approvals
(
    tenant_id    otpki_tenant_id references otpki_installations (tenant_id),
    work_item_id uuid        not null,
    user_id      uuid        not null,
    username     text        not null,

    created_at   timestamptz not null default now(),

    primary key (tenant_id, work_item_id, user_id),
    foreign key (tenant_id, work_item_id) references work_items (tenant_id, id) on delete cascade,
    foreign key (tenant_id, user_id) references users (tenant_id, id)
);
create index on work_item_approvals (tenant_id, user_id);
