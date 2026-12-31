-- name: BRSKIFindIssuance :many
select payload
from brski_masa_issuances
where config_id = $1
  and issuer = $2
  and serial = $3
  and (request_digest = $4 or nonce_key = $5);

-- name: BRSKIInsertIssuance :execrows
insert into brski_masa_issuances (id, config_id, issuer, serial, request_digest, nonce_key, payload)
values ($1, $2, $3, $4, $5, $6, $7)
on conflict do nothing;

-- name: BRSKIInsertAudit :exec
insert into brski_masa_audit (id, config_id, issuer, serial, requester_fingerprint, event, created_at, retain_until,
                              max_records)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: BRSKIAuditAccess :one
select coalesce(min(max_records), 0)::integer as max_records
from brski_masa_audit
where config_id = $1
  and issuer = $2
  and serial = $3
  and requester_fingerprint = $4;

-- name: BRSKIAuditCount :one
select count(*)
from brski_masa_audit
where config_id = $1
  and issuer = $2
  and serial = $3;

-- name: BRSKIAuditEvents :many
select event
from ( select event,
              created_at,
              id,
              sum(octet_length(event) + 1) over (order by created_at desc, id desc) as response_bytes
       from brski_masa_audit
       where config_id = $1
         and issuer = $2
         and serial = $3
         and octet_length(event) > 0
         and (retain_until is null or retain_until > $4)
       order by created_at desc, id desc
       limit $5 ) bounded
where response_bytes <= 1048448
order by created_at desc, id desc;

-- name: BRSKIResolveAuditIssuer :one
select decode(min(encode(a.issuer, 'hex')), 'hex')::bytea as issuer
from brski_masa_audit a
         join brski_masa_issuances i on i.id = a.id and i.tenant_id is not distinct from a.tenant_id
where a.config_id = $1
  and a.serial = $2
  and a.requester_fingerprint = $3
  and (octet_length(sqlc.arg(wire_issuer)::bytea) = 0 or
       (convert_from(i.payload, 'UTF8')::jsonb -> 'Input' ->> 'IDevIDIssuer') =
       encode(sqlc.arg(wire_issuer)::bytea, 'base64'))
having count(distinct a.issuer) = 1;
