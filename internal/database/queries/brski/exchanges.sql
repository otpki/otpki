-- name: BRSKIGetExchange :one
select payload
from brski_exchanges
where id = $1;

-- name: BRSKIFindExchange :many
select payload
from brski_exchanges
where config_id = $1
  and issuer = $2
  and serial = $3
  and (request_digest = $4 or nonce_key = $5);

-- name: BRSKIReplaceExchange :exec
update brski_exchanges
set active  = false,
    payload = jsonb_set(payload, '{Active}', 'false'::jsonb)
where config_id = $1
  and issuer = $2
  and serial = $3
  and active;

-- name: BRSKIInsertExchange :execrows
insert into brski_exchanges (id, config_id, issuer, serial, request_digest, nonce_key, active, expires_at, retain_until,
                             payload)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
on conflict do nothing;

-- name: BRSKIUpdateExchange :exec
update brski_exchanges
set payload    = $2,
    expires_at = $3
where id = $1;

-- name: BRSKIGetActiveExchange :one
select payload
from brski_exchanges
where config_id = $1
  and issuer = $2
  and serial = $3
  and active;
