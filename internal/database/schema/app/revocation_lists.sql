-- atlas:import ../functions.sql
-- atlas:import certificate_authorities.sql
-- atlas:import keys.sql

create table revocation_lists
(
    tenant_id                otpki_tenant_id references otpki_installations (tenant_id),
    id                       uuid primary key     default generate_uuid(),

    artifact                 bytea       not null,
    certificate_authority_id uuid        not null,

    number                   numeric     not null,
    base_crl_number          numeric,
    is_delta                 boolean     not null default false,
    signing_key_id           uuid        not null,
    partition_identifier     text        not null default '',

    this_update              timestamptz not null,
    next_update              timestamptz not null,

    foreign key (tenant_id, certificate_authority_id) references certificate_authorities (tenant_id, id) on delete cascade,
    foreign key (tenant_id, signing_key_id) references keys (tenant_id, id) on delete cascade,
    unique (tenant_id, id),
    unique (tenant_id, certificate_authority_id, number, partition_identifier),
    check (octet_length(artifact) > 0),
    check (this_update < next_update),
    check ((is_delta and base_crl_number is not null) or not is_delta)
);
create index on revocation_lists (tenant_id, certificate_authority_id, number desc);
