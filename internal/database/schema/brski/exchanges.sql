-- atlas:import ../app/protocol_configs.sql

create table brski_exchanges
(
    tenant_id      otpki_tenant_id references otpki_installations (tenant_id),
    id             uuid primary key,
    config_id      uuid        not null,
    issuer         bytea       not null check (octet_length(issuer) = 32),
    serial         text        not null,
    request_digest bytea       not null check (octet_length(request_digest) = 32),
    nonce_key      bytea       not null,
    active         boolean     not null,
    expires_at     timestamptz not null,
    retain_until   timestamptz not null,
    payload        jsonb       not null,
    foreign key (tenant_id, config_id) references protocol_configs (tenant_id, id) on delete cascade,
    unique (tenant_id, id, config_id, issuer, serial),
    unique (tenant_id, config_id, issuer, serial, request_digest),
    unique (tenant_id, config_id, issuer, serial, nonce_key)
);
create unique index brski_one_active_exchange on brski_exchanges (tenant_id, config_id, issuer, serial) where active;
create index brski_exchange_retention on brski_exchanges (tenant_id, retain_until);
