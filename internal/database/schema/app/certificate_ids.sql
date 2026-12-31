-- atlas:import certificates.sql

-- this is primarily just a lookup for ocsp
create table certificate_ids
(
    tenant_id        otpki_tenant_id references otpki_installations (tenant_id),
    certificate_id   uuid    not null,

    hash_algorithm   integer not null, -- x509pb.HashAlgorithm
    issuer_name_hash bytea   not null,
    issuer_key_hash  bytea   not null,
    serial_number    numeric not null,

    foreign key (tenant_id, certificate_id) references certificates (tenant_id, id) on delete cascade,
    check (serial_number >= 0)
);
create unique index on certificate_ids (tenant_id, hash_algorithm, issuer_name_hash, issuer_key_hash, serial_number);
create index on certificate_ids (tenant_id, certificate_id);
