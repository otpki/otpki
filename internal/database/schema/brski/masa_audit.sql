-- atlas:import ../app/protocol_configs.sql

create table brski_masa_issuances
(
    tenant_id      otpki_tenant_id references otpki_installations (tenant_id),
    id             uuid primary key,
    config_id      uuid  not null,
    issuer         bytea not null check (octet_length(issuer) = 32),
    serial         text  not null,
    request_digest bytea not null check (octet_length(request_digest) = 32),
    nonce_key      bytea not null,
    payload        bytea not null,
    foreign key (tenant_id, config_id) references protocol_configs (tenant_id, id) on delete cascade,
    unique (tenant_id, id, config_id, issuer, serial),
    unique (tenant_id, config_id, issuer, serial, request_digest),
    unique (tenant_id, config_id, issuer, serial, nonce_key)
);
create table brski_masa_audit
(
    tenant_id             otpki_tenant_id references otpki_installations (tenant_id),
    id                    uuid primary key,
    config_id             uuid        not null,
    issuer                bytea       not null check (octet_length(issuer) = 32),
    serial                text        not null,
    requester_fingerprint bytea       not null check (octet_length(requester_fingerprint) = 32),
    event                 bytea       not null,
    created_at            timestamptz not null,
    retain_until          timestamptz,
    max_records           integer     not null check (max_records > 0),
    foreign key (tenant_id, config_id) references protocol_configs (tenant_id, id) on delete cascade,
    foreign key (tenant_id, id, config_id, issuer, serial) references brski_masa_issuances (tenant_id, id, config_id, issuer, serial) on delete cascade
);
create index on brski_masa_audit (tenant_id, config_id, issuer, serial, created_at);
