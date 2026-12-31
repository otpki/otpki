create table acme_accounts
(
    tenant_id  otpki_tenant_id references otpki_installations (tenant_id),
    id         bigint primary key generated always as identity,

    created_at timestamptz  not null default now(),
    updated_at timestamptz  not null default now(),

    status     integer      not null,
    contacts   text[],
    tos_agreed boolean      not null,
    jwk_json   jsonb        not null,
    jwk_hash   bytea        not null,

    unique (tenant_id, id),
    unique (tenant_id, jwk_hash)
);
create index on acme_accounts (tenant_id, status);
