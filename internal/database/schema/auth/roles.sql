-- atlas:import ../functions.sql

create table roles
(
    tenant_id   otpki_tenant_id references otpki_installations (tenant_id),
    id          uuid not null default generate_uuid(),

    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now(),

    name        text        not null check (length(trim(name)) > 0),
    description text        not null,
    system_role boolean     not null default false,
    -- how the role was created; maps common.auth.v1.RoleSource:
    -- 0 = manual (fully mutable), 1 = oidc (auto-provisioned by the OIDC login
    -- flow. name is locked, the rest is mutable, manual delete is allowed)
    source      integer     not null default 0,

    -- Built-in roles use stable IDs shared by independent tenant installations.
    primary key (tenant_id, id),
    unique (tenant_id, id),
    unique (tenant_id, name)
);
create index on roles (tenant_id, system_role);
