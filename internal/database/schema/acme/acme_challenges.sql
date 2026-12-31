-- atlas:import acme_accounts.sql
-- atlas:import acme_authorizations.sql

create table acme_challenges
(
    tenant_id        otpki_tenant_id references otpki_installations (tenant_id),
    id               bigint primary key generated always as identity,

    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now(),

    account_id       bigint      not null,
    authorization_id bigint      not null,
    challenge_type   integer     not null,
    status           integer     not null,
    error_type       integer,
    validated_at     timestamptz,
    error_json       jsonb,
    token            text        not null,

    foreign key (tenant_id, account_id) references acme_accounts (tenant_id, id) on delete cascade,
    foreign key (tenant_id, authorization_id) references acme_authorizations (tenant_id, id) on delete cascade,
    unique (tenant_id, id)
);
create index on acme_challenges (tenant_id, status);
create index on acme_challenges (tenant_id, account_id);
create index on acme_challenges (tenant_id, authorization_id);
