-- custom type for defining the tenant id
create domain otpki_tenant_id as uuid not null default nullif(current_setting('otpki.tenant_id', true), '')::uuid;

-- The database pins its region and remembers the latest directory epoch.
create table otpki_runtime
(
    id             integer primary key check (id = 1),
    mode           text    not null check (mode in ('standalone', 'saas')),
    schema_version integer not null default 1 check (schema_version = 1),
    region         text    not null default 'standalone',
    directory_id   text    not null default '',
    authority_epoch bigint not null default 0
);

-- new databases start in standalone mode until they are configured for saas
insert into otpki_runtime (id, mode) values (1, 'standalone');

-- contains information about the tenant installations on the given "region"
-- or runtime/instance
create table otpki_installations
(
    tenant_id                    uuid primary key,               -- each installation is keyed by their tenant (tenant can only have 1 install per region/runtime)
    id                           uuid        not null unique,    -- id of this tenant's installation
    state                        text        not null check (state in ('provisioning', 'active', 'suspended', 'retired', 'disabled')),
    -- Track the latest control-plane request and the last generation applied successfully.
    lifecycle_generation         bigint      not null default 0,
    lifecycle_applied_generation bigint      not null default 0,
    lifecycle_failed             boolean     not null default false,
    lifecycle_initialized        boolean     not null default false, -- Skip bootstrap after it succeeds.
    authorization_valid_until    timestamptz,                     -- An active SaaS installation serves while its authorization is current.
    public_origin                text        not null default '', -- Canonical origin for login and protocol endpoints.
    unique (tenant_id, id)
);
create index otpki_installations_active on otpki_installations (state, id);

-- standalone requests use this installation as their tenant scope
insert into otpki_installations (tenant_id, id, state)
values ('00000000-0000-0000-0000-000000000001',
        '00000000-0000-0000-0000-000000000001',
        'active');
