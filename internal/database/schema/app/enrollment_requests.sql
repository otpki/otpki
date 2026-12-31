-- atlas:import ../functions.sql
-- atlas:import ../auth/work_items.sql
-- atlas:import end_entities.sql
-- atlas:import certificates.sql

create table enrollment_requests
(
    tenant_id      otpki_tenant_id references otpki_installations (tenant_id),
    id             uuid primary key     default generate_uuid(),

    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now(),

    end_entity_id  uuid        not null,
    status         bigint      not null,
    certificate_id uuid        null,
    work_item_id   uuid        null,
    request_format text        not null,
    request_data   bytea       not null,
    protocol       bigint      not null,

    foreign key (tenant_id, end_entity_id) references end_entities (tenant_id, id) on update no action on delete cascade,
    foreign key (tenant_id, certificate_id) references certificates (tenant_id, id) on update no action on delete no action,
    foreign key (tenant_id, work_item_id) references work_items (tenant_id, id) on update no action on delete no action,
    unique (tenant_id, id),
    check (status >= 0)
);
create index on enrollment_requests (tenant_id, end_entity_id);
create index on enrollment_requests (tenant_id, certificate_id);
create unique index on enrollment_requests (tenant_id, work_item_id) where work_item_id is not null;
