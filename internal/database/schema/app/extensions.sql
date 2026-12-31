-- atlas:import ../functions.sql

create table custom_certificate_extensions
(
    tenant_id      otpki_tenant_id references otpki_installations (tenant_id),
    id             uuid primary key     default generate_uuid(),

    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now(),

    oid            text        not null check (length(trim(oid)) > 0),
    name           text        not null check (length(trim(name)) > 0),
    description    text        not null,
    critical       boolean     not null,
    required       boolean     not null,
    dynamic        boolean     not null,
    value_encoding integer     not null,
    value          bytea       not null,

    unique (tenant_id, id),
    unique (tenant_id, oid),
    unique (tenant_id, name)
);

create table custom_extended_key_usages
(
    tenant_id   otpki_tenant_id references otpki_installations (tenant_id),
    id          uuid primary key     default generate_uuid(),

    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now(),

    oid         text        not null check (length(trim(oid)) > 0),
    name        text        not null check (length(trim(name)) > 0),
    description text        not null,

    unique (tenant_id, id),
    unique (tenant_id, oid),
    unique (tenant_id, name)
);
