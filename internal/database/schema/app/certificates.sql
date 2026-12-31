-- atlas:import ../functions.sql
-- atlas:import profiles_certificate.sql
-- atlas:import keys.sql
-- atlas:import certificate_authorities.sql
-- atlas:import end_entities.sql

-- generic certificate/credential inventory. every cert imported
-- or issued is accounted for here
create table certificates
(
    tenant_id             otpki_tenant_id references otpki_installations (tenant_id),
    id                    uuid primary key     default generate_uuid(),

    created_at            timestamptz not null default now(),
    updated_at            timestamptz not null default now(), -- should almost never be updated

    provider_id           text        not null check (provider_id ~ '^[a-z][a-z0-9._-]*$'),
    provider_metadata     bytea       not null,

    format                text        not null check (length(trim(format)) > 0),
    data                  bytea       not null,

    fingerprint_sha256    bytea       not null,
    fingerprint_sha1      bytea       not null,
    public_key_hash       text,

    -- generic presentation fields only. never use these strings for path
    -- validation or security decisions.
    display_name          text        not null,
    serial_display        text        not null,
    subject_display       text        not null,
    issuer_display        text        not null,

    -- numeric x509 serial normalized from serial_display at write time.
    -- NULL for non-x509 artifacts whose display is not a parseable serial.
    serial_number_numeric numeric,

    not_before            timestamptz,
    not_after             timestamptz,

    unique (tenant_id, id),
    unique (tenant_id, id, provider_id),
    unique (tenant_id, provider_id, fingerprint_sha256),

    check (octet_length(data) > 0),
    check (octet_length(fingerprint_sha256) = 32),
    check (octet_length(fingerprint_sha1) = 20),
    check ( not_before is null or not_after is null or not_before <= not_after )
);

-- Keep recovery data and enrollment requests when a certificate is removed.
create function clear_certificate_references() returns trigger
    language plpgsql as
$fn$
begin
    update end_entity_key_recovery_data
    set certificate_id = null
    where tenant_id = old.tenant_id and certificate_id = old.id;

    update enrollment_requests
    set certificate_id = null
    where tenant_id = old.tenant_id and certificate_id = old.id;

    return old;
end
$fn$;

create trigger clear_certificate_references_before_delete
    before delete on certificates
    for each row execute function clear_certificate_references();

create index on certificates (tenant_id, provider_id);
create index on certificates (tenant_id, created_at desc);
create index on certificates (tenant_id, not_after) where not_after is not null;
create index on certificates (tenant_id, updated_at asc, id asc);
create index on certificates (tenant_id, fingerprint_sha1);
create index on certificates (tenant_id, provider_id, public_key_hash);
create index on certificates (tenant_id, serial_display);

-- this is how we store our chain itself
-- we store it as references between certificates
-- so it is agnostic of the provider. trust anchors/roots
-- have no entry here
create table certificate_issuers
(
    tenant_id             otpki_tenant_id references otpki_installations (tenant_id),
    certificate_id        uuid not null,
    issuer_certificate_id uuid not null,

    primary key (tenant_id, certificate_id),
    foreign key (tenant_id, certificate_id) references certificates (tenant_id, id) on delete cascade,
    foreign key (tenant_id, issuer_certificate_id) references certificates (tenant_id, id) on delete no action deferrable initially immediate,
    check (certificate_id != issuer_certificate_id)
);
create index on certificate_issuers (tenant_id, issuer_certificate_id);

-- a managed CA's current certs are stored here
create table certificate_authority_certificates
(
    tenant_id                otpki_tenant_id references otpki_installations (tenant_id),
    certificate_id           uuid not null,
    certificate_authority_id uuid not null,

    -- the rest of this model is NULL, unless this CA cert is managed by us

    -- generation stores this cert's place in the overall lifecycle of CA certs
    -- for example:
    --  1. ca is created, cert A is created with key 1. this cert is "active" and gen=1
    --  2. ca is renewed, cert B is created with key 1. cert B is "active" w/ gen=2. cert A is "renewed"
    --  3. ca rollover is prepared, cert C is created with key 2. cert C is "rollover" w/ gen=3. cert B is "active" w/ gen=2. cert A is "renewed" w/ gen=1
    --  4. ca rollover is active, cert C is now "active" w/ gen=3. cert B w/ key 1 is "renewed" w/ gen=2.
    --  5. ca is renewed, cert D is created with key 2. cert D is "active" w/ gen=4. cert C is "renewed" w/ gen=3
    generation               bigint,
    key_id                   uuid,
    alternative_key_id       uuid,

    -- NULL/NULL means staged.
    -- set/NULL means active.
    -- set/set means historical.
    activated_at             timestamptz, -- set when CA cert is brought out of rollover staging (or issued)
    retired_at               timestamptz, -- set when CA cert is "renewed"

    primary key (tenant_id, certificate_id),
    foreign key (tenant_id, certificate_id) references certificates (tenant_id, id) on delete cascade,
    foreign key (tenant_id, certificate_authority_id) references certificate_authorities (tenant_id, id) on delete cascade,
    foreign key (tenant_id, key_id) references keys (tenant_id, id) on delete restrict,
    foreign key (tenant_id, alternative_key_id) references keys (tenant_id, id) on delete restrict,
    check ( (generation is null and key_id is null and alternative_key_id is null and activated_at is null and
             retired_at is null) or (generation > 0 and (retired_at is null or activated_at is not null)) )
);
-- ensure only 1 active, 1 staged for rollover, and that generation is monotonically increasing
create unique index on certificate_authority_certificates (tenant_id, certificate_authority_id, generation) where generation is not null;
create unique index on certificate_authority_certificates (tenant_id, certificate_authority_id) where generation is not null and activated_at is not null and retired_at is null;
create unique index on certificate_authority_certificates (tenant_id, certificate_authority_id) where generation is not null and activated_at is null and retired_at is null;

create index on certificate_authority_certificates (tenant_id, certificate_authority_id, generation desc) where generation is not null;
create index on certificate_authority_certificates (tenant_id, key_id) where key_id is not null;

-- link (new-with-old) certificates created during CA renewal or rollover.
-- These are not active credentials but are associated with the CA lifecycle.
create table certificate_authority_link_certificates
(
    tenant_id                otpki_tenant_id references otpki_installations (tenant_id),
    certificate_id           uuid        not null,
    certificate_authority_id uuid        not null,
    generation               bigint      not null,
    key_id                   uuid        not null,
    alternative_key_id       uuid,
    created_at               timestamptz not null default now(),

    primary key (tenant_id, certificate_id),
    foreign key (tenant_id, certificate_id) references certificates (tenant_id, id) on delete cascade,
    foreign key (tenant_id, certificate_authority_id) references certificate_authorities (tenant_id, id) on delete cascade,
    foreign key (tenant_id, key_id) references keys (tenant_id, id) on delete restrict,
    foreign key (tenant_id, alternative_key_id) references keys (tenant_id, id) on delete restrict,
    unique (tenant_id, certificate_authority_id, generation)
);
create index on certificate_authority_link_certificates (tenant_id, certificate_authority_id);

-- certificates issued by this system.
create table issued_certificates
(
    tenant_id                          otpki_tenant_id references otpki_installations (tenant_id),
    certificate_id                     uuid        not null,

    issued_from_certificate_profile_id uuid        not null,
    end_entity_id                      uuid,

    -- logical signer.
    issued_by_certificate_authority_id uuid        not null,

    -- exact signing key generation. this remains meaningful for SSH, where
    -- issuer_certificate_id is normally NULL.
    issued_by_key_id                   uuid        not null,
    issued_by_alternative_key_id       uuid,

    protocol_used                      integer     not null,

    -- operational revocation partition. empty means unpartitioned. Providers
    -- that do not partition revocation state simply leave it empty.
    partition_identifier               text        not null,
    status_updated_at                  timestamptz not null default now(),

    primary key (tenant_id, certificate_id),
    foreign key (tenant_id, certificate_id) references certificates (tenant_id, id) on delete cascade,
    foreign key (tenant_id, issued_from_certificate_profile_id) references certificate_profiles (tenant_id, id) on delete restrict,
    foreign key (tenant_id, end_entity_id) references end_entities (tenant_id, id) on delete no action,
    foreign key (tenant_id, issued_by_certificate_authority_id) references certificate_authorities (tenant_id, id) on delete restrict,
    foreign key (tenant_id, issued_by_key_id) references keys (tenant_id, id) on delete restrict,
    foreign key (tenant_id, issued_by_alternative_key_id) references keys (tenant_id, id) on delete restrict
);
create index on issued_certificates (tenant_id, issued_from_certificate_profile_id);
create index on issued_certificates (tenant_id, issued_by_certificate_authority_id);
create index on issued_certificates (tenant_id, issued_by_certificate_authority_id, issued_by_key_id);
create index on issued_certificates (tenant_id, status_updated_at asc, certificate_id asc);

-- provider-neutral revocation inventory
create table revocation_info
(
    tenant_id                otpki_tenant_id references otpki_installations (tenant_id),
    id                       uuid primary key     default generate_uuid(), -- stable row identity for status consumers (e.g. OCSP work queues)
    certificate_authority_id uuid        not null,                         -- determined by ca key lookup
    key_id                   uuid        not null,                         -- provided in request, or lookup by hash
    certificate_id           uuid,                                         -- only set if provided at revocation time OR serial+ca lookup finds match

    serial_number            text        not null,                         -- technically this should be left to the provider to decipher, but we have it here for index
    -- numeric x509 serial normalized from serial_number at write time. NULL
    -- when the provider serial is not a parseable numeric/hex representation.
    serial_number_numeric    numeric,
    revoked_at               timestamptz not null,
    revocation_reason        text        not null,                         -- up to the provider to decipher
    partition_identifier     text        not null,                         -- empty if none
    not_after                timestamptz null,                             -- certificate expiry, nullable
    updated_at               timestamptz not null default now(),           -- authoritative change cursor for revocation consumers

    foreign key (tenant_id, certificate_authority_id) references certificate_authorities (tenant_id, id) on delete cascade,
    foreign key (tenant_id, key_id) references keys (tenant_id, id) on delete cascade,
    foreign key (tenant_id, certificate_id) references certificates (tenant_id, id) on delete cascade,
    unique (tenant_id, id)
);
create unique index on revocation_info (tenant_id, certificate_authority_id, key_id, serial_number);
create unique index on revocation_info (tenant_id, certificate_id) where certificate_id is not null;
create index on revocation_info (tenant_id, certificate_authority_id, revoked_at desc);
create index on revocation_info (tenant_id, updated_at asc, certificate_authority_id, key_id, serial_number);
