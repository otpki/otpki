-- name: ReadTenantCatalog :many
select coalesce(c.relname::text,'')::text AS table_name,
       (a.attname is not null)::boolean AS has_tenant,
       coalesce(((a.atttypid='pg_catalog.uuid'::pg_catalog.regtype and a.attnotnull)
         or (t.typtype='d' and t.typbasetype='pg_catalog.uuid'::pg_catalog.regtype and t.typnotnull))
         and not exists(select 1 from pg_catalog.pg_constraint nn
                        where nn.conrelid=c.oid and nn.contype='n'
                          and a.attnum=any(nn.conkey) and not nn.convalidated),false)::boolean AS tenant_uuid_not_null,
       exists(select 1 from pg_catalog.pg_attribute i
              where i.attrelid=c.oid and i.attname='installation_id'
                and i.attnum>0 and not i.attisdropped) AS has_installation
from pg_catalog.pg_namespace n
left join pg_catalog.pg_class c
  on c.relnamespace=n.oid and c.relkind in ('r','p')
left join pg_catalog.pg_attribute a
  on a.attrelid=c.oid and a.attname='tenant_id'
    and a.attnum>0 and not a.attisdropped
left join pg_catalog.pg_type t
  on t.oid=a.atttypid
where n.nspname=sqlc.arg(schema_name)::text
order by c.relname;

-- name: ReadRuntimeMarker :one
SELECT * FROM otpki_runtime WHERE id = 1;

-- name: SetRuntimeSearchPath :exec
SELECT pg_catalog.set_config('search_path', sqlc.arg(search_path)::text, true);

-- name: VerifyQueryScope :one
SELECT true;
