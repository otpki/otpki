-- atlas:import ../functions.sql
-- atlas:import ../auth/approval_profiles.sql
-- atlas:import keys.sql
-- atlas:import profiles_certificate.sql

create table certificate_authorities
(
    tenant_id                               otpki_tenant_id references otpki_installations (tenant_id),
    id                                      uuid primary key     default generate_uuid(),

    created_at                              timestamptz not null default now(),
    updated_at                              timestamptz not null default now(),

    name                                    text        not null check (length(trim(name)) between 3 and 64),
    description                             text        not null,

    status                                  integer     not null,

    key                                     uuid,
    alternative_key                         uuid,
    rollover_key                            uuid,
    rollover_alternative_key                uuid,

    issuer                                  integer     not null,

    issuer_certificate_authority_id         uuid,

    certificate_profile_id                  uuid        not null,

    ephemeral_end_entity                    boolean     not null,
    ephemeral_certificate                   boolean     not null,
    leave_end_entity_unfinished             boolean     not null,
    reject_key_reuse                        boolean     not null default false,
    enforce_unique_public_keys              boolean     not null default false,

    add_edit_end_entity_approval_profile_id uuid,
    revocation_approval_profile_id          uuid,
    ca_activation_approval_profile_id       uuid,
    key_recovery_approval_profile_id        uuid,

    revocation_reason                       text        not null,
    revoked_at                              timestamptz,

    provider_id                             text        not null check (provider_id ~ '^[a-z][a-z0-9._-]*$'),
    provider_config                         bytea       not null,

    foreign key (tenant_id, key) references keys (tenant_id, id) on delete restrict,
    foreign key (tenant_id, alternative_key) references keys (tenant_id, id) on delete restrict,
    foreign key (tenant_id, rollover_key) references keys (tenant_id, id) on delete restrict,
    foreign key (tenant_id, rollover_alternative_key) references keys (tenant_id, id) on delete restrict,
    foreign key (tenant_id, issuer_certificate_authority_id) references certificate_authorities (tenant_id, id) on delete restrict deferrable initially immediate,
    foreign key (tenant_id, certificate_profile_id) references certificate_profiles (tenant_id, id) on delete restrict,
    foreign key (tenant_id, add_edit_end_entity_approval_profile_id) references approval_profiles (tenant_id, id) on delete no action,
    foreign key (tenant_id, revocation_approval_profile_id) references approval_profiles (tenant_id, id) on delete no action,
    foreign key (tenant_id, ca_activation_approval_profile_id) references approval_profiles (tenant_id, id) on delete no action,
    foreign key (tenant_id, key_recovery_approval_profile_id) references approval_profiles (tenant_id, id) on delete no action,
    unique (tenant_id, id),
    unique (tenant_id, name),
    constraint certificate_authorities_key_reuse_persistence_check check (not ((reject_key_reuse or enforce_unique_public_keys) and ephemeral_certificate)),
    check ( (issuer = 2 and issuer_certificate_authority_id is not null) or
            (issuer != 2 and issuer_certificate_authority_id is null) ),
    check ( issuer_certificate_authority_id is null or issuer_certificate_authority_id != id ),
    check ( (status = 6 and revoked_at is not null) or (status != 6 and revoked_at is null) )
);
create index on certificate_authorities (tenant_id, status);
create index on certificate_authorities (tenant_id, provider_id);
create index on certificate_authorities (tenant_id, key);
create index on certificate_authorities (tenant_id, issuer_certificate_authority_id) where issuer_certificate_authority_id is not null;

-- CertificateProfile.allowed_certificate_authority_ids is repeated, so it remains
-- normalized rather than becoming a mask-addressable scalar column.
create table certificate_profile_certificate_authorities
(
    tenant_id                otpki_tenant_id references otpki_installations (tenant_id),
    certificate_profile_id   uuid not null,
    certificate_authority_id uuid not null,

    primary key (tenant_id, certificate_profile_id, certificate_authority_id),
    foreign key (tenant_id, certificate_profile_id) references certificate_profiles (tenant_id, id) on delete cascade deferrable initially immediate,
    foreign key (tenant_id, certificate_authority_id) references certificate_authorities (tenant_id, id) on delete cascade deferrable initially immediate
);
create index on certificate_profile_certificate_authorities (tenant_id, certificate_authority_id);
