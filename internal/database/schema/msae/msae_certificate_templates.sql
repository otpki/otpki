-- atlas:import ../functions.sql
-- atlas:import ../app/protocol_configs.sql

create table msae_certificate_templates
(
    tenant_id                             otpki_tenant_id references otpki_installations (tenant_id),
    id                                    uuid primary key     default generate_uuid(),

    created_at                            timestamptz not null default now(),
    updated_at                            timestamptz not null default now(),

    protocol_config_id                    uuid,
    name                                  text        not null,
    display_name                          text        not null,
    common_name                           text        not null,
    distinguished_name                    text        not null,
    when_created                          timestamptz not null,
    when_changed                          timestamptz not null,
    oid                                   jsonb       not null,
    version                               text        not null,
    schema_version                        integer     not null,
    certificate_application_policies      jsonb       not null,
    ra_application_policies               jsonb       not null,
    critical_extensions                   jsonb       not null,
    extended_key_usage                    jsonb       not null,
    validity_period                       interval    not null,
    renewal_period                        interval    not null,
    key_usage                             integer     not null,
    default_key_spec                      integer     not null,
    certificate_template_flags            integer[]   not null,
    certificate_template_name_flags       integer[]   not null,
    certificate_template_enrollment_flags integer[]   not null,
    private_key_flags                     integer[]   not null,
    minimum_key_size                      bigint      not null,
    default_csps                          text[]      not null,

    foreign key (tenant_id, protocol_config_id) references protocol_configs (tenant_id, id) on delete cascade,
    unique (tenant_id, id)
);
create index on msae_certificate_templates (tenant_id, protocol_config_id);
create unique index on msae_certificate_templates (tenant_id, name, protocol_config_id);
