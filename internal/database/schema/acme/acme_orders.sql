-- atlas:import acme_accounts.sql

create table acme_orders
(
    tenant_id             otpki_tenant_id references otpki_installations (tenant_id),
    id                    bigint primary key generated always as identity,

    created_at            timestamptz not null default now(),
    updated_at            timestamptz not null default now(),

    account_id            bigint      not null,
    status                integer     not null,
    certificate_der       bytea,
    certificate_chain_der bytea[]     not null default '{}',
    ari_identifier        text,
    replaces_order_id     bigint,
    enrollment_request_id uuid,
    expires_at            timestamptz,
    not_before            timestamptz,
    not_after             timestamptz,
    error_json            jsonb,

    foreign key (tenant_id, account_id) references acme_accounts (tenant_id, id) on delete cascade,
    foreign key (tenant_id, replaces_order_id) references acme_orders (tenant_id, id),
    unique (tenant_id, id)
);
create index on acme_orders (tenant_id, status);
create index on acme_orders (tenant_id, account_id);
create unique index idx_acme_orders_ari_identifier on acme_orders (tenant_id, ari_identifier) where ari_identifier is not null;
create index on acme_orders (tenant_id, replaces_order_id) where replaces_order_id is not null;
-- Order status 5 is invalid. Invalid orders retain their historical predecessor
-- while no longer reserving it against another replacement attempt.
create unique index on acme_orders (tenant_id, replaces_order_id) where replaces_order_id is not null and status != 5;
