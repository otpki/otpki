-- atlas:import ../functions.sql
-- atlas:import key_storage_configs.sql

create table keys
(
    tenant_id             otpki_tenant_id references otpki_installations (tenant_id),
    id                    uuid primary key     default generate_uuid(),

    created_at            timestamptz not null default now(),
    updated_at            timestamptz not null default now(),

    name                  text        not null,
    description           text        not null,
    key_type              integer     not null,
    key_config_data       bytea,
    key_storage_config_id uuid        not null,
    key_driver_type       text        not null check (key_driver_type ~ '^[a-z][a-z0-9._-]*$'),
    public_key_data       bytea       not null,
    public_key_hash       text        not null,

    foreign key (tenant_id, key_storage_config_id) references key_storage_configs (tenant_id, id) on delete cascade,
    unique (tenant_id, id),
    unique (tenant_id, name)
);
create index on keys (tenant_id, public_key_hash);
create index on keys (tenant_id, key_driver_type);
create index on keys (tenant_id, key_storage_config_id);

create table key_storage_config_crypto_keys
(
    tenant_id             otpki_tenant_id references otpki_installations (tenant_id),
    key_storage_config_id uuid not null,
    crypto_key_id         uuid not null,

    primary key (tenant_id, key_storage_config_id),
    foreign key (tenant_id, key_storage_config_id) references key_storage_configs (tenant_id, id) on delete cascade,
    foreign key (tenant_id, crypto_key_id) references keys (tenant_id, id) on delete no action deferrable initially immediate
);
create index on key_storage_config_crypto_keys (tenant_id, crypto_key_id);
