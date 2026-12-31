-- atlas:import ../functions.sql
-- atlas:import certificate_authorities.sql
-- atlas:import profiles_certificate.sql
-- atlas:import profiles_end_entity.sql
-- atlas:import end_entities.sql

create table publishers
(
    tenant_id      otpki_tenant_id references otpki_installations (tenant_id),
    id             uuid primary key     default generate_uuid(),

    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now(),

    name           text        not null check (length(trim(name)) > 0),
    description    text        not null,
    publisher_type text        not null check (publisher_type ~ '^[a-z][a-z0-9._-]*$'),
    config_data    bytea       not null,

    unique (tenant_id, id),
    unique (tenant_id, name)
);
create index on publishers (tenant_id, publisher_type);

create table certificate_authority_publishers
(
    tenant_id                otpki_tenant_id references otpki_installations (tenant_id),
    certificate_authority_id uuid not null,
    publisher_id             uuid not null,
    primary key (tenant_id, certificate_authority_id, publisher_id),
    foreign key (tenant_id, certificate_authority_id) references certificate_authorities (tenant_id, id) on delete cascade,
    foreign key (tenant_id, publisher_id) references publishers (tenant_id, id) on delete cascade
);
create index on certificate_authority_publishers (tenant_id, publisher_id);

create table certificate_profile_publishers
(
    tenant_id              otpki_tenant_id references otpki_installations (tenant_id),
    certificate_profile_id uuid not null,
    publisher_id           uuid not null,
    primary key (tenant_id, certificate_profile_id, publisher_id),
    foreign key (tenant_id, certificate_profile_id) references certificate_profiles (tenant_id, id) on delete cascade,
    foreign key (tenant_id, publisher_id) references publishers (tenant_id, id) on delete cascade
);
create index on certificate_profile_publishers (tenant_id, publisher_id);

create table end_entity_publishers
(
    tenant_id     otpki_tenant_id references otpki_installations (tenant_id),
    end_entity_id uuid not null,
    publisher_id  uuid not null,
    primary key (tenant_id, end_entity_id, publisher_id),
    foreign key (tenant_id, end_entity_id) references end_entities (tenant_id, id) on delete cascade,
    foreign key (tenant_id, publisher_id) references publishers (tenant_id, id) on delete cascade
);
create index on end_entity_publishers (tenant_id, publisher_id);

create table end_entity_profile_publishers
(
    tenant_id             otpki_tenant_id references otpki_installations (tenant_id),
    end_entity_profile_id uuid not null,
    publisher_id          uuid not null,
    primary key (tenant_id, end_entity_profile_id, publisher_id),
    foreign key (tenant_id, end_entity_profile_id) references end_entity_profiles (tenant_id, id) on delete cascade,
    foreign key (tenant_id, publisher_id) references publishers (tenant_id, id) on delete cascade
);
create index on end_entity_profile_publishers (tenant_id, publisher_id);

-- Durable, regional publisher handoff. Payloads are encrypted with the
-- installation DEK before they are stored here.
create table publisher_outbox
(
    tenant_id    otpki_tenant_id references otpki_installations (tenant_id),
    id           uuid primary key,
    task_type    text        not null,
    task_queue   text        not null,
    payload      bytea       not null,
    available_at timestamptz not null default now(),
    lease_token  uuid,
    attempts     integer     not null default 0,
    created_at   timestamptz not null default now()
);
create index on publisher_outbox (tenant_id, available_at, id);