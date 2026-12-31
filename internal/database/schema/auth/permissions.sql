-- atlas:import ../functions.sql
-- atlas:import roles.sql

-- each role has their own set of permissions
create table permissions
(
    tenant_id     otpki_tenant_id references otpki_installations (tenant_id),
    id            uuid primary key default generate_uuid(),

    -- roles are the owners of permissions, no need to keep track of delete/update/create at
    role_id       uuid    not null, -- 1:M roles:permissions

    is_allowed    boolean not null,
    resource_type integer not null, -- core or compile-time plugin enum ID; when unspecified, is_allowed controls all resources
    action_type   integer not null, -- core or compile-time plugin enum ID; when unspecified, is_allowed grants all actions on a particular resource
    object_id     uuid,             -- when unspecified, is_allowed grants a particular action to all objects, note: not a FK since this is a reference to any arbitrary object
    -- when object_id is specified, is_allowed controls this specific action on this specific object
    -- when object_id is specified but action_type is unspecified, is_allowed grants all actions on this specific object

    foreign key (tenant_id, role_id) references roles (tenant_id, id) on delete cascade,
    unique (tenant_id, id),
    constraint hierarchy_integrity check (
        -- if object_id is specified or action_type is specified,
        -- resource_type must be specified
        ((object_id is null and action_type = 0) or resource_type != 0) )
);
create index on permissions (tenant_id, role_id);
