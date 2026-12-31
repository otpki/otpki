-- atlas:import ../functions.sql

create table protocol_configs
(
    tenant_id     otpki_tenant_id references otpki_installations (tenant_id),
    id            uuid primary key     default generate_uuid(),
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now(),

    name          text        not null check (length(trim(name)) > 0),
    description   text        not null,
    protocol_type text        not null check (protocol_type ~ '^[a-z][a-z0-9._-]*$'),
    config_data   bytea       not null,

    unique (tenant_id, id),
    unique (tenant_id, protocol_type, name)
);
