-- atlas:import ../app/certificates.sql
-- atlas:import ../app/certificate_ids.sql
-- atlas:import ../app/revocation_lists.sql

-- Per-protocol cursor over the authoritative status stream. Rows are
-- (status_updated_at, certificate_id) keyset positions; certificate_id is only
-- a deterministic tie-breaker within a timestamp bucket.
create table ocsp_status_harvest_cursor
(
    tenant_id            otpki_tenant_id references otpki_installations (tenant_id),
    name                 text        not null,
    after_updated_at     timestamptz not null,
    after_certificate_id uuid        not null,
    updated_at           timestamptz not null default now(),
    primary key (tenant_id, name)
);

-- Durable per-protocol queue of certificates that need a fresh signed OCSP
-- response. certificate_id references the status-row key exposed by
-- ocsp_certificate_status (a certificates.id for issued certificates, or a
-- revocation_info.id for revocations of certificates we never issued). It is
-- intentionally not a foreign key: the status relation is a view.
create table ocsp_preproduction_work
(
    tenant_id         otpki_tenant_id references otpki_installations (tenant_id),
    protocol_name     text        not null,
    certificate_id    uuid        not null,
    status_updated_at timestamptz not null,

    priority          smallint    not null,
    due_at            timestamptz not null,

    lease_token       text,
    lease_until       timestamptz,
    attempts          integer     not null default 0,
    last_error        text,

    updated_at        timestamptz not null default now(),

    primary key (tenant_id, protocol_name, certificate_id)
);

create index on ocsp_preproduction_work (tenant_id, protocol_name, priority desc, due_at asc, certificate_id asc);
create index on ocsp_preproduction_work (tenant_id, lease_until) where lease_until is not null;

-- Delegated responder certificates issued by the plugin, keyed by issuer.
create table ocsp_responder_bindings
(
    tenant_id                        otpki_tenant_id references otpki_installations (tenant_id),
    protocol_name                    text        not null,
    issuing_certificate_authority_id uuid        not null,
    issuer_certificate_id            uuid        not null,
    responder_key_id                 uuid        not null,
    responder_certificate_der        bytea       not null,
    responder_certificate_chain_der  bytea[]     not null default '{}',
    not_before                       timestamptz not null,
    not_after                        timestamptz not null,
    updated_at                       timestamptz not null default now(),
    primary key (tenant_id, protocol_name, issuer_certificate_id),
    foreign key (tenant_id, issuing_certificate_authority_id) references certificate_authorities (tenant_id, id) on delete cascade,
    foreign key (tenant_id, issuer_certificate_id) references certificates (tenant_id, id) on delete cascade,
    foreign key (tenant_id, responder_key_id) references keys (tenant_id, id) on delete cascade
);

create index on ocsp_responder_bindings (tenant_id, not_after asc);
create index on ocsp_responder_bindings (tenant_id, responder_key_id, issuer_certificate_id);

-- issued_certificates.status_updated_at is the authoritative status cursor for
-- issued certificates; a revocation upsert must move it forward so view-based
-- consumers observe the change. Fires for both linked inserts and re-upserts.
create function ocsp_touch_issued_certificate_status() returns trigger
    language plpgsql as
$fn$
begin
    if new.certificate_id is not null then
        update issued_certificates
        set status_updated_at = now()
        where tenant_id = new.tenant_id
          and certificate_id = new.certificate_id;
    end if;
    return null;
end
$fn$;

create trigger trg_ocsp_revocation_issued_status
    after insert or update
    on revocation_info
    for each row
execute function ocsp_touch_issued_certificate_status();

-- The OCSP status relation. One row per issued certificate plus one row per
-- revocation that does not resolve to an issued certificate (revoked certs we
-- never issued, or serial-only revocations). All columns are derived from the
-- authoritative inventory, so status answers are always consistent with the
-- issuance/revocation tables at read time.
--
-- Lookup affordances baked into the shape:
--   * certificate_id           unique per row; the preproduction queue key.
--   * source_certificate_id    certificates.id when the cert is known.
--   * issuer_link_certificate_id  raw certificate_issuers edge (sargable).
--   * issuer_certificate_id    effective issuer cert (edge else CA cert that
--                              matches the signing key).
--   * serial_number            numeric x509 serial (certificate_ids first,
--                              display fallback).
-- issuer+serial revocation lookups for certificates we never issued: this is
-- the only reachability path for serial-only revocations, so it must be
-- index-driven. serial_number_numeric is normalized by the app at write time
-- and matches the view's arm-A serial_number column.
create index on revocation_info (tenant_id, certificate_authority_id, key_id, serial_number_numeric);

-- First-appearance CRL lookup for the status view: the base CRL in a
-- revocation's (authority, partition) scope issued after the revocation.
create index on revocation_lists (tenant_id, certificate_authority_id, partition_identifier, number asc) where not is_delta;

-- NB: sqlc takes view-column nullability from the first UNION arm; the
-- revocation arm (with its legitimately-nullable certificate joins) is listed
-- first on purpose. View row order is unspecified either way.
create view ocsp_certificate_status with (security_invoker = true) as


select ri.id                                                                      as certificate_id,
       ri.certificate_id                                                          as source_certificate_id,
       ri.updated_at                                                              as status_updated_at,
       ri.certificate_authority_id                                                as issued_by_certificate_authority_id,
       coalesce(iss.certificate_id, '00000000-0000-0000-0000-000000000000'::uuid) as issuer_certificate_id,
       null::uuid                                                                 as issuer_link_certificate_id,
       icert.format                                                               as issuer_certificate_format,
       icert.data                                                                 as issuer_certificate_data,
       ri.key_id                                                                  as issuer_key_id,
       c.format                                                                   as certificate_format,
       c.data                                                                     as certificate_data,
       -- stored numeric keeps idx_revocation_info_ocsp_lookup applicable for
       -- issuer+serial lookups. certificates linked via certificate_id remain
       -- reachable through certificate_ids + source_certificate_id.
       ri.serial_number_numeric                                                   as serial_number,
       ri.serial_number                                                           as serial_display,
       'revoked'::text                                                            as status,
       ri.revoked_at,
       ri.revocation_reason,
       c.not_before,
       coalesce(c.not_after, ri.not_after)                                        as not_after,
       crl.number                                                                 as crl_number,
       crl.this_update                                                            as crl_this_update
from revocation_info ri
         left join certificates c on c.id = ri.certificate_id
         left join lateral ( select cac.certificate_id
                             from certificate_authority_certificates cac
                                      join certificates c2 on c2.id = cac.certificate_id
                             where cac.certificate_authority_id = ri.certificate_authority_id
                               and (cac.key_id = ri.key_id or cac.alternative_key_id = ri.key_id)
                             order by (cac.retired_at is null) desc, cac.generation desc nulls last
                             limit 1 ) iss on true
         left join certificates icert
                   on icert.id = iss.certificate_id -- crlNumber/crlTime for the CrlID single-response extension: the first base
-- CRL in this revocation's scope whose thisUpdate covers the revocation. NULL
-- when the revocation has not appeared on a generated CRL yet.
         left join lateral ( select rl.number, rl.this_update
                             from revocation_lists rl
                             where rl.certificate_authority_id = ri.certificate_authority_id
                               and rl.partition_identifier = ri.partition_identifier
                               and not rl.is_delta
                               and rl.this_update >= ri.revoked_at
                             order by rl.number asc
                             limit 1 ) crl on true
where not exists ( select 1 from issued_certificates ic where ic.certificate_id = ri.certificate_id )

union all

select ic.certificate_id,
       ic.certificate_id                                                                                    as source_certificate_id,
       ic.status_updated_at,
       ic.issued_by_certificate_authority_id,
       coalesce(ci.issuer_certificate_id, iss.certificate_id,
                '00000000-0000-0000-0000-000000000000'::uuid)                                               as issuer_certificate_id,
       ci.issuer_certificate_id                                                                             as issuer_link_certificate_id,
       icert.format                                                                                         as issuer_certificate_format,
       icert.data                                                                                           as issuer_certificate_data,
       ic.issued_by_key_id                                                                                  as issuer_key_id,
       c.format                                                                                             as certificate_format,
       c.data                                                                                               as certificate_data,
       coalesce(cid.serial_number, c.serial_number_numeric)                                                 as serial_number,
       c.serial_display,
       case when ri.certificate_id is not null or rix.key_id is not null then 'revoked' else 'good' end     as status,
       coalesce(ri.revoked_at, rix.revoked_at)                                                              as revoked_at,
       coalesce(ri.revocation_reason, rix.revocation_reason, '')                                            as revocation_reason,
       c.not_before,
       c.not_after,
       crl.number                                                                                           as crl_number,
       crl.this_update                                                                                      as crl_this_update
from issued_certificates ic
         join certificates c on c.id = ic.certificate_id
         left join certificate_issuers ci on ci.certificate_id = ic.certificate_id
         left join lateral ( select cac.certificate_id
                             from certificate_authority_certificates cac
                             where cac.certificate_authority_id = ic.issued_by_certificate_authority_id
                               and (cac.key_id = ic.issued_by_key_id or cac.alternative_key_id = ic.issued_by_key_id)
                             order by (cac.retired_at is null) desc, cac.generation desc nulls last
                             limit 1 ) iss on ci.issuer_certificate_id is null
         left join certificates icert on icert.id = coalesce(ci.issuer_certificate_id, iss.certificate_id)
         left join lateral ( select cids.serial_number
                             from certificate_ids cids
                             where cids.certificate_id = ic.certificate_id
                             limit 1 ) cid on true
         left join revocation_info ri on ri.certificate_id = ic.certificate_id
         left join revocation_info rix on ri.certificate_id is null and rix.certificate_id is null and
                                          rix.certificate_authority_id = ic.issued_by_certificate_authority_id and
                                          rix.key_id = ic.issued_by_key_id and
                                          rix.serial_number_numeric = c.serial_number_numeric
-- Same CrlID resolution as arm B, over whichever revocation row resolved.
         left join lateral ( select rl.number, rl.this_update
                             from revocation_lists rl
                             where rl.certificate_authority_id =
                                   coalesce(ri.certificate_authority_id, rix.certificate_authority_id)
                               and rl.partition_identifier = coalesce(ri.partition_identifier, rix.partition_identifier)
                               and not rl.is_delta
                               and rl.this_update >= coalesce(ri.revoked_at, rix.revoked_at)
                             order by rl.number asc
                             limit 1 ) crl on ri.certificate_id is not null or rix.key_id is not null;
