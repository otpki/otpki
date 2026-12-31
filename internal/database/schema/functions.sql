-- Portable UUIDv7 (https://postgresql.verite.pro/blog/2024/07/15/uuid-v7-pure-sql.html)
-- Primitives only and works w/ PG 13+
create function generate_uuid() returns uuid
    language sql
    volatile parallel safe as
$fn$
select encode(set_bit(set_bit(overlay(uuid_send(gen_random_uuid()) placing
                                      substring(int8send(floor(extract(epoch from clock_timestamp()) * 1000)::bigint)
                                                from 3) from 1 for 6), 52, 1), 53, 1), 'hex')::uuid;
$fn$;
