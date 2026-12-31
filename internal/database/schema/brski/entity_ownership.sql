-- atlas:import ../app/end_entities.sql
-- atlas:import ../app/protocol_configs.sql

create table brski_entity_bindings
(
    tenant_id          otpki_tenant_id references otpki_installations (tenant_id),
    config_id          uuid    not null,
    issuer             bytea   not null check (octet_length(issuer) = 32),
    serial             text    not null,
    end_entity_id      uuid,
    live_end_entity_id uuid,
    bound              boolean not null default false,
    binding_exchange_id uuid,
    primary key (tenant_id, config_id, issuer, serial),
    check (not bound or end_entity_id is not null),
    check (live_end_entity_id is null or (bound and live_end_entity_id = end_entity_id)),
    foreign key (tenant_id, config_id) references protocol_configs (tenant_id, id) on delete cascade,
    foreign key (tenant_id, live_end_entity_id) references end_entities (tenant_id, id)
);


-- Clear optional references before an end entity is deleted. Keep the
-- tenant id in place so each referencing row stays in its tenant.
create function clear_brski_entity_reference() returns trigger
    language plpgsql as
$fn$
begin
    update brski_entity_bindings
    set live_end_entity_id=null
    where tenant_id = old.tenant_id and live_end_entity_id = old.id;
    return old;
end
$fn$;
create trigger clear_brski_entity_reference_before_delete
    before delete
    on end_entities
    for each row
execute function clear_brski_entity_reference();
