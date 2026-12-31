-- name: BRSKICompactionCandidates :many
select 'exchange'::text as kind, ex.id, ex.config_id, ex.issuer, ex.serial
from brski_exchanges ex
where ex.retain_until <= sqlc.arg(horizon)::timestamptz
  and ex.expires_at <= sqlc.arg(horizon)::timestamptz
  and coalesce(ex.payload ->> 'Compacted', 'false') = 'false'
union all
select 'enrollment'::text as kind, en.id, en.config_id, en.issuer, en.serial
from brski_enrollments en
         join brski_exchanges x on x.tenant_id = en.tenant_id and x.id = en.exchange_id
where x.retain_until <= sqlc.arg(horizon)::timestamptz
  and x.expires_at <= sqlc.arg(horizon)::timestamptz
  and coalesce(en.payload ->> 'Compacted', 'false') = 'false'
union all
select 'audit'::text as kind, a.id, a.config_id, a.issuer, a.serial
from brski_masa_audit a
where a.retain_until <= sqlc.arg(horizon)::timestamptz
  and octet_length(a.event) > 0
order by config_id, issuer, serial, kind, id
limit sqlc.arg(batch_limit)::integer;

-- name: BRSKICompactionExchange :one
select payload
from brski_exchanges
where id = $1
  and retain_until <= sqlc.arg(horizon)::timestamptz
  and expires_at <= sqlc.arg(horizon)::timestamptz
  and coalesce(payload ->> 'Compacted', 'false') = 'false';

-- name: BRSKICompactionEnrollment :one
select e.payload
from brski_enrollments e
         join brski_exchanges x on x.tenant_id = e.tenant_id and x.id = e.exchange_id
where e.id = $1
  and x.retain_until <= sqlc.arg(horizon)::timestamptz
  and x.expires_at <= sqlc.arg(horizon)::timestamptz
  and coalesce(e.payload ->> 'Compacted', 'false') = 'false';

-- name: BRSKICompactionAudit :one
select i.payload
from brski_masa_audit a
         join brski_masa_issuances i on i.tenant_id = a.tenant_id and i.id = a.id
where a.id = $1
  and a.retain_until <= sqlc.arg(horizon)::timestamptz
  and octet_length(a.event) > 0;

-- name: BRSKICompactIssuance :exec
update brski_masa_issuances
set payload = $2
where id = $1;

-- name: BRSKICompactAudit :exec
update brski_masa_audit
set event = ''::bytea
where id = $1;
