-- atlas:import ../functions.sql
-- atlas:import profiles_end_entity.sql
-- atlas:import profiles_certificate.sql
-- atlas:import certificate_authorities.sql

create table end_entities
(
    tenant_id                  otpki_tenant_id references otpki_installations (tenant_id),
    id                         uuid primary key     default generate_uuid(),

    created_at                 timestamptz not null default now(),
    updated_at                 timestamptz not null default now(),

    login_id                   text        not null check (length(trim(login_id)) between 3 and 255),
    display_name               text        not null,
    status                     integer     not null check (status >= 0),
    email                      text        not null,
    password                   text        not null,
    password_clear             bytea,
    description                text        not null,
    key_recoverable            boolean     not null default false,

    end_entity_profile_id      uuid        not null,
    certificate_profile_id     uuid        not null,
    certificate_authority_id   uuid        not null,

    validity_start_time_offset interval    not null,
    validity_start_date        timestamptz,
    validity_end_time_offset   interval    not null,
    validity_end_date          timestamptz,

    remaining_requests         bigint      not null default 1 check (remaining_requests >= 0),

    provider_id                text        not null check (provider_id ~ '^[a-z][a-z0-9._-]*$'),
    provider_config            bytea       not null,

    foreign key (tenant_id, end_entity_profile_id) references end_entity_profiles (tenant_id, id) on delete restrict,
    foreign key (tenant_id, certificate_profile_id) references certificate_profiles (tenant_id, id) on delete restrict,
    foreign key (tenant_id, certificate_authority_id) references certificate_authorities (tenant_id, id) on delete restrict,
    unique (tenant_id, id),
    unique (tenant_id, login_id),
    check ( validity_start_date is null or validity_end_date is null or validity_start_date < validity_end_date )
);

-- Keep issued certificates but clear their optional end entity link on delete.
create function clear_end_entity_references() returns trigger
    language plpgsql as
$fn$
begin
    update issued_certificates
    set end_entity_id = null
    where tenant_id = old.tenant_id and end_entity_id = old.id;

    return old;
end
$fn$;

create trigger clear_end_entity_references_before_delete
    before delete on end_entities
    for each row execute function clear_end_entity_references();

create index on end_entities (tenant_id, status);
create index on end_entities (tenant_id, remaining_requests);
-- Covers end_entity_profile_id lookups via the prefix, and lets the password
-- expiration scan range on updated_at within (profile, NEW) rows.
create index on end_entities (tenant_id, end_entity_profile_id, status, updated_at);
create index on end_entities (tenant_id, certificate_profile_id);
create index on end_entities (tenant_id, certificate_authority_id);
create index on end_entities (tenant_id, provider_id);
create index on end_entities (tenant_id, updated_at asc, id asc);
