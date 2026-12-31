-- atlas:import ../functions.sql
-- atlas:import ../app/keys.sql

-- Administrative client certificate issuers. These mint end-user mTLS
-- credentials that an external OIDC provider (e.g. Keycloak) authenticates
-- via its X.509 authenticator.
create table client_cert_issuers
(
    tenant_id   otpki_tenant_id references otpki_installations (tenant_id),
    id          uuid primary key     default generate_uuid(),

    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now(),

    name        text        not null check (length(trim(name)) > 0),
    key_id      uuid        not null,
    certificate bytea       not null,

    foreign key (tenant_id, key_id) references keys (tenant_id, id) on delete restrict,
    unique (tenant_id, id),
    unique (tenant_id, name)
);
create index on client_cert_issuers (tenant_id, key_id);
