-- name: BRSKIGetEnrollment :one
select payload
from brski_enrollments
where id = $1;

-- name: BRSKIFindEnrollment :many
select payload
from brski_enrollments
where config_id = $1
  and issuer = $2
  and serial = $3
  and protocol = $4
  and (request_digest = $5 or transaction_id = $6);

-- name: BRSKIInsertEnrollment :execrows
insert into brski_enrollments (id, config_id, issuer, serial, exchange_id, protocol, request_digest, transaction_id,
                               payload)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
on conflict do nothing;

-- name: BRSKIUpdateEnrollment :exec
update brski_enrollments
set payload = $2
where id = $1;
