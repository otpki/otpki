-- atlas:import ../functions.sql
-- atlas:import roles.sql
-- atlas:import groups.sql
-- atlas:import users.sql

create table approval_profiles
(
    tenant_id              otpki_tenant_id references otpki_installations (tenant_id),
    id                     uuid primary key     default generate_uuid(),

    created_at             timestamptz not null default now(),
    updated_at             timestamptz not null default now(),

    name                   text        not null check (length(trim(name)) > 0),
    description            text        not null,
    num_approvals_required integer     not null default 1,

    unique (tenant_id, id),
    unique (tenant_id, name)
);

-- Clear optional references before an approval profile is deleted. Keep the
-- tenant id in place so each referencing row stays in its tenant.
create function clear_approval_profile_references() returns trigger
    language plpgsql as
$fn$
begin
    update certificate_profiles
    set add_edit_end_entity_approval_profile_id = null
    where tenant_id = old.tenant_id and add_edit_end_entity_approval_profile_id = old.id;

    update certificate_profiles
    set revocation_approval_profile_id = null
    where tenant_id = old.tenant_id and revocation_approval_profile_id = old.id;

    update certificate_profiles
    set key_recovery_approval_profile_id = null
    where tenant_id = old.tenant_id and key_recovery_approval_profile_id = old.id;

    update certificate_authorities
    set add_edit_end_entity_approval_profile_id = null
    where tenant_id = old.tenant_id and add_edit_end_entity_approval_profile_id = old.id;

    update certificate_authorities
    set revocation_approval_profile_id = null
    where tenant_id = old.tenant_id and revocation_approval_profile_id = old.id;

    update certificate_authorities
    set ca_activation_approval_profile_id = null
    where tenant_id = old.tenant_id and ca_activation_approval_profile_id = old.id;

    update certificate_authorities
    set key_recovery_approval_profile_id = null
    where tenant_id = old.tenant_id and key_recovery_approval_profile_id = old.id;

    return old;
end
$fn$;

create trigger clear_approval_profile_references_before_delete
    before delete on approval_profiles
    for each row execute function clear_approval_profile_references();

create table approval_profile_roles
(
    tenant_id           otpki_tenant_id references otpki_installations (tenant_id),
    approval_profile_id uuid not null,
    role_id             uuid not null,

    primary key (tenant_id, approval_profile_id, role_id),
    foreign key (tenant_id, approval_profile_id) references approval_profiles (tenant_id, id) on delete cascade,
    foreign key (tenant_id, role_id) references roles (tenant_id, id) on delete cascade
);
create index on approval_profile_roles (tenant_id, role_id);

create table approval_profile_groups
(
    tenant_id           otpki_tenant_id references otpki_installations (tenant_id),
    approval_profile_id uuid not null,
    group_id            uuid not null,

    primary key (tenant_id, approval_profile_id, group_id),
    foreign key (tenant_id, approval_profile_id) references approval_profiles (tenant_id, id) on delete cascade,
    foreign key (tenant_id, group_id) references groups (tenant_id, id) on delete cascade
);
create index on approval_profile_groups (tenant_id, group_id);

create table approval_profile_users
(
    tenant_id           otpki_tenant_id references otpki_installations (tenant_id),
    approval_profile_id uuid not null,
    user_id             uuid not null,

    primary key (tenant_id, approval_profile_id, user_id),
    foreign key (tenant_id, approval_profile_id) references approval_profiles (tenant_id, id) on delete cascade,
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade
);
create index on approval_profile_users (tenant_id, user_id);
