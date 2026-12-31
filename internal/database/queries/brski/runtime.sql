-- name: BRSKIConfigExists :one
select exists(select 1 from protocol_configs where id=$1 and protocol_type='brski');

-- name: BRSKIUpsertEntityBinding :exec
insert into brski_entity_bindings (config_id,issuer,serial) values($1,$2,$3) on conflict (tenant_id,config_id,issuer,serial) do nothing;

-- name: BRSKIGetEntityBinding :one
select end_entity_id,live_end_entity_id,bound,binding_exchange_id from brski_entity_bindings where config_id=$1 and issuer=$2 and serial=$3;

-- name: BRSKISetEntityBinding :exec
update brski_entity_bindings set end_entity_id=$4,live_end_entity_id=null,bound=false,binding_exchange_id=$5 where config_id=$1 and issuer=$2 and serial=$3;

-- name: BRSKIBindLiveEntity :exec
update brski_entity_bindings set end_entity_id=$4,live_end_entity_id=$4,bound=true,binding_exchange_id=$5 where config_id=$1 and issuer=$2 and serial=$3;
