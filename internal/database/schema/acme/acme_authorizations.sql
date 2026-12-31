-- atlas:import acme_accounts.sql

create table acme_authorizations
(
    tenant_id                otpki_tenant_id references otpki_installations (tenant_id),
    id                       bigint primary key generated always as identity,

    created_at               timestamptz not null default now(),
    updated_at               timestamptz not null default now(),

    account_id               bigint      not null,
    identifier_type          text        not null,
    identifier_value         text        not null,
    wildcard                 boolean     not null default false,
    attested_key_fingerprint bytea,
    attestation_format       text,
    validation_policy_hash   bytea,
    status                   integer     not null,
    expires_at               timestamptz,
    error_json               jsonb,

    foreign key (tenant_id, account_id) references acme_accounts (tenant_id, id) on delete cascade,
    unique (tenant_id, id)
);
create index on acme_authorizations (tenant_id, status);
create index on acme_authorizations (tenant_id, account_id);
