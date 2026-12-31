create table envcrypto_config
(
    tenant_id   otpki_tenant_id references otpki_installations (tenant_id),
    id          bigint      not null check (id = 1),
    wrapped_dek bytea       not null,
    created_at  timestamptz not null default now(),

    primary key (tenant_id, id)
);
