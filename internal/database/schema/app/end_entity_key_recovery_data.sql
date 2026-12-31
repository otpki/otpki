-- atlas:import ../functions.sql
-- atlas:import end_entities.sql
-- atlas:import certificates.sql

-- Key material archived for end entity key recovery. key_data is a PKCS#8
-- private key encrypted with the environment token.
create table end_entity_key_recovery_data
(
    tenant_id      otpki_tenant_id references otpki_installations (tenant_id),
    id             uuid primary key     default generate_uuid(),

    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now(),

    end_entity_id  uuid        not null,
    certificate_id uuid,

    key_type       integer     not null check (key_type >= 0),
    key_data       bytea       not null,

    foreign key (tenant_id, end_entity_id) references end_entities (tenant_id, id) on update no action on delete cascade,
    foreign key (tenant_id, certificate_id) references certificates (tenant_id, id) on update no action on delete no action,
    unique (tenant_id, id)
);
create index on end_entity_key_recovery_data (tenant_id, end_entity_id);
create index on end_entity_key_recovery_data (tenant_id, certificate_id);
