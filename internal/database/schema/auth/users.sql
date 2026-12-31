-- atlas:import ../functions.sql
-- atlas:import groups.sql
-- atlas:import roles.sql

create table users
(
    tenant_id      otpki_tenant_id references otpki_installations (tenant_id),
    id             uuid primary key     default generate_uuid(),

    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now(),

    username       text        not null check (length(trim(username)) > 0),
    first_name     text        not null,
    last_name      text        not null,
    email          text        not null,
    description    text        not null,
    disabled       boolean     not null,
    is_system_user boolean     not null,
    oidc_issuer    text        not null,
    oidc_subject   text        not null,

    unique (tenant_id, id),
    unique (tenant_id, username)
);
create index on users (tenant_id, email) where email != '';
create index on users (tenant_id, disabled);
create unique index on users (tenant_id, oidc_subject, oidc_issuer) where oidc_subject != '' and oidc_issuer != '';

create table users_groups
(
    tenant_id otpki_tenant_id references otpki_installations (tenant_id),
    user_id   uuid not null,
    group_id  uuid not null,
    primary key (tenant_id, user_id, group_id),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade,
    foreign key (tenant_id, group_id) references groups (tenant_id, id) on delete cascade
);
create index on users_groups (tenant_id, group_id);

create table users_roles
(
    tenant_id otpki_tenant_id references otpki_installations (tenant_id),
    user_id   uuid not null,
    role_id   uuid not null,
    primary key (tenant_id, user_id, role_id),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade,
    foreign key (tenant_id, role_id) references roles (tenant_id, id) on delete cascade
);
create index on users_roles (tenant_id, role_id);
