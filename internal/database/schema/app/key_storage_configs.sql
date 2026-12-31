-- atlas:import ../functions.sql

create table key_storage_configs
(
    tenant_id                 otpki_tenant_id references otpki_installations (tenant_id),
    id                        uuid primary key     default generate_uuid(),

    created_at                timestamptz not null default now(),
    updated_at                timestamptz not null default now(),

    name                      text        not null,
    description               text        not null,
    key_driver_type           text        not null check (key_driver_type ~ '^[a-z][a-z0-9._-]*$'),
    config_data               bytea,
    plugin_data               bytea,
    enable_activation         boolean     not null,
    auto_activation           boolean     not null,
    auto_activation_code      bytea       not null,
    verify_activation         boolean     not null,
    activation_code_to_verify text        not null,

    unique (tenant_id, id)
);
create index on key_storage_configs (tenant_id, name);
create index on key_storage_configs (tenant_id, key_driver_type);
