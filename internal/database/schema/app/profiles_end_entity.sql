-- atlas:import ../functions.sql
-- atlas:import certificate_authorities.sql
-- atlas:import profiles_certificate.sql

-- End entity profile.
--
-- Mask-addressable scalar columns use the exact EndEntityProfile proto field
-- names. Repeated relationship fields remain normalized outside this table.
create table end_entity_profiles
(
    tenant_id                            otpki_tenant_id references otpki_installations (tenant_id),
    id                                   uuid not null default generate_uuid(),

    created_at                           timestamptz not null default now(),
    updated_at                           timestamptz not null default now(),

    name                                 text        not null check (length(trim(name)) between 3 and 64),
    description                          text        not null,

    login_id_prefix                      text        not null,
    login_id_suffix                      text        not null,
    login_id_auto_generated              boolean     not null,
    login_id_validation                  boolean     not null,
    login_id_regex                       text        not null,

    default_password                     text        not null,
    password_required                    boolean     not null,
    password_auto_generated              boolean     not null,
    password_generation_charset          integer     not null,
    password_generation_length           bigint      not null check (password_generation_length = 0 or password_generation_length >= 4),
    minimum_password_strength            bigint      not null,
    store_cleartext_password             boolean     not null,
    password_expiration                  interval    not null default '0 seconds' check (password_expiration >= '0 seconds'),

    use_email                            boolean     not null,
    email_required                       boolean     not null,
    email_domain_modifiable              boolean     not null,
    email_domain                         text        not null,

    use_key_recoverable                  boolean     not null default false,
    key_recoverable                      boolean     not null default false,
    key_recoverable_required             boolean     not null default false,

    default_certificate_profile_id       uuid,
    default_certificate_authority_id     uuid,

    use_validity_start_time              boolean     not null,
    validity_start_time_modifiable       boolean     not null,
    validity_start_time_offset           interval    not null,
    validity_start_date                  timestamptz not null,

    use_validity_end_time                boolean     not null,
    validity_end_time_modifiable         boolean     not null,
    validity_end_time_offset             interval    not null,
    validity_end_date                    timestamptz not null,

    allowed_requests                     bigint      not null default 1 check (allowed_requests >= 0),
    allow_renewal_before_expiration_days bigint      not null check (allow_renewal_before_expiration_days >= 0),

    provider_id                          text        not null check (provider_id ~ '^[a-z][a-z0-9._-]*$'),
    provider_config                      bytea       not null,

    foreign key (tenant_id, default_certificate_profile_id) references certificate_profiles (tenant_id, id) on delete restrict,
    foreign key (tenant_id, default_certificate_authority_id) references certificate_authorities (tenant_id, id) on delete restrict,
    -- Each tenant has its own built-in empty profile with the same stable ID.
    primary key (tenant_id, id),
    unique (tenant_id, id),
    unique (tenant_id, name)
);
create index on end_entity_profiles (tenant_id, provider_id);

create table end_entity_profile_certificate_profiles
(
    tenant_id              otpki_tenant_id references otpki_installations (tenant_id),
    end_entity_profile_id  uuid not null,
    certificate_profile_id uuid not null,

    primary key (tenant_id, end_entity_profile_id, certificate_profile_id),
    foreign key (tenant_id, end_entity_profile_id) references end_entity_profiles (tenant_id, id) on delete cascade,
    foreign key (tenant_id, certificate_profile_id) references certificate_profiles (tenant_id, id) on delete restrict
);
create index on end_entity_profile_certificate_profiles (tenant_id, certificate_profile_id);

create table end_entity_profile_certificate_authorities
(
    tenant_id                otpki_tenant_id references otpki_installations (tenant_id),
    end_entity_profile_id    uuid not null,
    certificate_authority_id uuid not null,

    primary key (tenant_id, end_entity_profile_id, certificate_authority_id),
    foreign key (tenant_id, end_entity_profile_id) references end_entity_profiles (tenant_id, id) on delete cascade,
    foreign key (tenant_id, certificate_authority_id) references certificate_authorities (tenant_id, id) on delete restrict
);
create index on end_entity_profile_certificate_authorities (tenant_id, certificate_authority_id);
