-- atlas:import ../functions.sql
-- atlas:import ../auth/approval_profiles.sql

-- Core certificate profile.
--
-- Mask-addressable scalar columns use the exact CertificateProfile proto field
-- names. Repeated relationship fields remain normalized outside this table.
create table certificate_profiles
(
    tenant_id                               otpki_tenant_id references otpki_installations (tenant_id),
    id                                      uuid primary key     default generate_uuid(),

    created_at                              timestamptz not null default now(),
    updated_at                              timestamptz not null default now(),

    name                                    text        not null check (length(trim(name)) between 3 and 64),
    description                             text        not null,

    purpose                                 integer     not null check (purpose > 0),

    validity_duration                       interval    not null,
    validity_end_date                       timestamptz not null,
    validity_offset                         interval    not null,
    allow_validity_override                 boolean     not null,
    allow_expired_validity_end_date         boolean     not null,

    forbidden_expiration_days               integer[]   not null default '{}',
    expiration_adjustment_direction         integer     not null default 0,

    ephemeral_certificate                   boolean     not null default false,

    add_edit_end_entity_approval_profile_id uuid,
    revocation_approval_profile_id          uuid,
    key_recovery_approval_profile_id        uuid,

    provider_id                             text        not null check (provider_id ~ '^[a-z][a-z0-9._-]*$'),
    provider_config                         bytea       not null,

    foreign key (tenant_id, add_edit_end_entity_approval_profile_id) references approval_profiles (tenant_id, id) on delete no action,
    foreign key (tenant_id, revocation_approval_profile_id) references approval_profiles (tenant_id, id) on delete no action,
    foreign key (tenant_id, key_recovery_approval_profile_id) references approval_profiles (tenant_id, id) on delete no action,
    unique (tenant_id, id),
    unique (tenant_id, name)
);
create index on certificate_profiles (tenant_id, purpose);
create index on certificate_profiles (tenant_id, provider_id);
