-- atlas:import acme_orders.sql
-- atlas:import acme_authorizations.sql

create table acme_order_authorizations
(
    tenant_id        otpki_tenant_id references otpki_installations (tenant_id),
    order_id         bigint      not null,
    authorization_id bigint      not null,
    created_at       timestamptz not null default now(),

    primary key (tenant_id, order_id, authorization_id),
    foreign key (tenant_id, order_id) references acme_orders (tenant_id, id) on delete cascade,
    foreign key (tenant_id, authorization_id) references acme_authorizations (tenant_id, id) on delete cascade
);
create index on acme_order_authorizations (tenant_id, authorization_id);
