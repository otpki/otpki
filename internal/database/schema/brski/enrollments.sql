-- atlas:import exchanges.sql

create table brski_enrollments
(
    tenant_id      otpki_tenant_id references otpki_installations (tenant_id),
    id             uuid primary key,
    config_id      uuid  not null,
    issuer         bytea not null check (octet_length(issuer) = 32),
    serial         text  not null,
    exchange_id    uuid  not null,
    protocol       text  not null check (protocol in ('est', 'cmp')),
    request_digest bytea not null check (octet_length(request_digest) = 32),
    transaction_id bytea,
    payload        jsonb not null,
    foreign key (tenant_id, config_id) references protocol_configs (tenant_id, id) on delete cascade,
    foreign key (tenant_id, exchange_id, config_id, issuer, serial) references brski_exchanges (tenant_id, id, config_id, issuer, serial) on delete cascade,
    unique (tenant_id, config_id, issuer, serial, protocol, request_digest)
);
create unique index on brski_enrollments (tenant_id, config_id, issuer, serial, protocol, transaction_id) where transaction_id is not null;
