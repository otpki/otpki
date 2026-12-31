-- atlas:import ../functions.sql

create table oidc_providers
(
    tenant_id                 otpki_tenant_id references otpki_installations (tenant_id),
    id                        uuid primary key     default generate_uuid(),

    created_at                timestamptz not null default now(),
    updated_at                timestamptz not null default now(),

    name                      text        not null check (length(trim(name)) > 0),
    client_id                 text        not null,
    client_secret             text        not null,
    issuer_url                text        not null,
    backchannel_url           text        not null,
    redirect_url              text        not null,
    post_logout_url           text        not null,
    scopes                    text[]      not null,

    -- note: max skew not used for token introspection since token issuer is also validator
    max_skew                  interval    not null, -- for token validation, the max allowed time difference for token validity
    session_max_inactive      interval    not null, -- duration in which an inactive session is considered expired
    session_max_length        interval    not null, -- total max session length
    create_unknown_users      boolean     not null,
    create_unknown_roles      boolean     not null,
    x509_direct_grant_enabled boolean     not null default false,
    x509_cert_forward_header  text        not null default 'ssl-client-cert',

    unique (tenant_id, id),
    unique (tenant_id, name),
    unique (tenant_id, issuer_url)
);
