-- atlas:import ../app/protocol_configs.sql
-- atlas:import msae_certificate_templates.sql

create table msae_template_mappings
(
    tenant_id               otpki_tenant_id references otpki_installations (tenant_id),
    msae_protocol_config_id uuid not null,
    certificate_template_id uuid not null,
    certificate_profile_id  uuid not null, -- not a FK since it lives on the IS
    end_entity_profile_id   uuid not null, -- not a FK since it lives on the IS
    primary key (tenant_id, msae_protocol_config_id, certificate_template_id),
    foreign key (tenant_id, msae_protocol_config_id) references protocol_configs (tenant_id, id) on delete cascade,
    foreign key (tenant_id, certificate_template_id) references msae_certificate_templates (tenant_id, id) on delete cascade
);
