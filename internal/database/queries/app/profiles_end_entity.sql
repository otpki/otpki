-- name: InsertEndEntityProfile :one
WITH inserted_profile AS (
    INSERT INTO end_entity_profiles (
        name,
        description,
        login_id_prefix,
        login_id_suffix,
        login_id_auto_generated,
        login_id_validation,
        login_id_regex,
        default_password,
        password_required,
        password_auto_generated,
        password_generation_charset,
        password_generation_length,
        minimum_password_strength,
        store_cleartext_password,
        password_expiration,
        use_email,
        email_required,
        email_domain_modifiable,
        email_domain,
        use_key_recoverable,
        key_recoverable,
        key_recoverable_required,
        default_certificate_profile_id,
        default_certificate_authority_id,
        use_validity_start_time,
        validity_start_time_modifiable,
        validity_start_time_offset,
        validity_start_date,
        use_validity_end_time,
        validity_end_time_modifiable,
        validity_end_time_offset,
        validity_end_date,
        allowed_requests,
        allow_renewal_before_expiration_days,
        provider_id,
        provider_config
    ) VALUES (
        sqlc.arg('name'),
        sqlc.arg('description'),
        sqlc.arg('login_id_prefix'),
        sqlc.arg('login_id_suffix'),
        sqlc.arg('login_id_auto_generated'),
        sqlc.arg('login_id_validation'),
        sqlc.arg('login_id_regex'),
        sqlc.arg('default_password'),
        sqlc.arg('password_required'),
        sqlc.arg('password_auto_generated'),
        sqlc.arg('password_generation_charset'),
        sqlc.arg('password_generation_length'),
        sqlc.arg('minimum_password_strength'),
        sqlc.arg('store_cleartext_password'),
        sqlc.arg('password_expiration'),
        sqlc.arg('use_email'),
        sqlc.arg('email_required'),
        sqlc.arg('email_domain_modifiable'),
        sqlc.arg('email_domain'),
        sqlc.arg('use_key_recoverable'),
        sqlc.arg('key_recoverable'),
        sqlc.arg('key_recoverable_required'),
        sqlc.arg('default_certificate_profile_id'),
        sqlc.arg('default_certificate_authority_id'),
        sqlc.arg('use_validity_start_time'),
        sqlc.arg('validity_start_time_modifiable'),
        sqlc.arg('validity_start_time_offset'),
        sqlc.arg('validity_start_date'),
        sqlc.arg('use_validity_end_time'),
        sqlc.arg('validity_end_time_modifiable'),
        sqlc.arg('validity_end_time_offset'),
        sqlc.arg('validity_end_date'),
        sqlc.arg('allowed_requests'),
        sqlc.arg('allow_renewal_before_expiration_days'),
        sqlc.arg('provider_id'),
        sqlc.arg('provider_config')
    )
    RETURNING id
),
inserted_certificate_profiles AS (
    INSERT INTO end_entity_profile_certificate_profiles (
        end_entity_profile_id,
        certificate_profile_id
    )
    SELECT inserted_profile.id, certificate_profile_id
    FROM inserted_profile
    CROSS JOIN LATERAL unnest(sqlc.arg('available_certificate_profile_ids')::uuid[]) AS certificate_profiles(certificate_profile_id)
    ON CONFLICT DO NOTHING
),
inserted_certificate_authorities AS (
    INSERT INTO end_entity_profile_certificate_authorities (
        end_entity_profile_id,
        certificate_authority_id
    )
    SELECT inserted_profile.id, certificate_authority_id
    FROM inserted_profile
    CROSS JOIN LATERAL unnest(sqlc.arg('available_certificate_authority_ids')::uuid[]) AS certificate_authorities(certificate_authority_id)
    ON CONFLICT DO NOTHING
),
inserted_publishers AS (
    INSERT INTO end_entity_profile_publishers (
        end_entity_profile_id,
        publisher_id
    )
    SELECT inserted_profile.id, publisher_id
    FROM inserted_profile
    CROSS JOIN LATERAL unnest(sqlc.arg('available_publisher_ids')::uuid[]) AS publishers(publisher_id)
    ON CONFLICT DO NOTHING
)
SELECT id FROM inserted_profile;

-- name: BootstrapEndEntityProfile :exec
-- Upsert the "empty" end entity profile at startup. The row is system-managed
-- and cannot be modified through the API, so on conflict every value column
-- is refreshed. multiple replicas racing at boot converge on the same row, and
-- rows bootstrapped by older versions are reconciled to the canonical
-- definition. All values come from endentityprofile.EmptyProfile(). the
-- runtime proto is the source of truth.
INSERT INTO end_entity_profiles (
    id,
    name,
    description,
    login_id_prefix,
    login_id_suffix,
    login_id_auto_generated,
    login_id_validation,
    login_id_regex,
    default_password,
    password_required,
    password_auto_generated,
    password_generation_charset,
    password_generation_length,
    minimum_password_strength,
    store_cleartext_password,
    password_expiration,
    use_email,
    email_required,
    email_domain_modifiable,
    email_domain,
    use_key_recoverable,
    key_recoverable,
    key_recoverable_required,
    default_certificate_profile_id,
    default_certificate_authority_id,
    use_validity_start_time,
    validity_start_time_modifiable,
    validity_start_time_offset,
    validity_start_date,
    use_validity_end_time,
    validity_end_time_modifiable,
    validity_end_time_offset,
    validity_end_date,
    allowed_requests,
    allow_renewal_before_expiration_days,
    provider_id,
    provider_config
) VALUES (
    sqlc.arg('id'),
    sqlc.arg('name'),
    sqlc.arg('description'),
    sqlc.arg('login_id_prefix'),
    sqlc.arg('login_id_suffix'),
    sqlc.arg('login_id_auto_generated'),
    sqlc.arg('login_id_validation'),
    sqlc.arg('login_id_regex'),
    sqlc.arg('default_password'),
    sqlc.arg('password_required'),
    sqlc.arg('password_auto_generated'),
    sqlc.arg('password_generation_charset'),
    sqlc.arg('password_generation_length'),
    sqlc.arg('minimum_password_strength'),
    sqlc.arg('store_cleartext_password'),
    sqlc.arg('password_expiration'),
    sqlc.arg('use_email'),
    sqlc.arg('email_required'),
    sqlc.arg('email_domain_modifiable'),
    sqlc.arg('email_domain'),
    sqlc.arg('use_key_recoverable'),
    sqlc.arg('key_recoverable'),
    sqlc.arg('key_recoverable_required'),
    sqlc.narg('default_certificate_profile_id'),
    sqlc.narg('default_certificate_authority_id'),
    sqlc.arg('use_validity_start_time'),
    sqlc.arg('validity_start_time_modifiable'),
    sqlc.arg('validity_start_time_offset'),
    sqlc.arg('validity_start_date'),
    sqlc.arg('use_validity_end_time'),
    sqlc.arg('validity_end_time_modifiable'),
    sqlc.arg('validity_end_time_offset'),
    sqlc.arg('validity_end_date'),
    sqlc.arg('allowed_requests'),
    sqlc.arg('allow_renewal_before_expiration_days'),
    sqlc.arg('provider_id'),
    sqlc.arg('provider_config')
) ON CONFLICT (tenant_id, id) DO UPDATE SET
    name = EXCLUDED.name,
    description = EXCLUDED.description,
    login_id_prefix = EXCLUDED.login_id_prefix,
    login_id_suffix = EXCLUDED.login_id_suffix,
    login_id_auto_generated = EXCLUDED.login_id_auto_generated,
    login_id_validation = EXCLUDED.login_id_validation,
    login_id_regex = EXCLUDED.login_id_regex,
    default_password = EXCLUDED.default_password,
    password_required = EXCLUDED.password_required,
    password_auto_generated = EXCLUDED.password_auto_generated,
    password_generation_charset = EXCLUDED.password_generation_charset,
    password_generation_length = EXCLUDED.password_generation_length,
    minimum_password_strength = EXCLUDED.minimum_password_strength,
    store_cleartext_password = EXCLUDED.store_cleartext_password,
    password_expiration = EXCLUDED.password_expiration,
    use_email = EXCLUDED.use_email,
    email_required = EXCLUDED.email_required,
    email_domain_modifiable = EXCLUDED.email_domain_modifiable,
    email_domain = EXCLUDED.email_domain,
    use_key_recoverable = EXCLUDED.use_key_recoverable,
    key_recoverable = EXCLUDED.key_recoverable,
    key_recoverable_required = EXCLUDED.key_recoverable_required,
    default_certificate_profile_id = EXCLUDED.default_certificate_profile_id,
    default_certificate_authority_id = EXCLUDED.default_certificate_authority_id,
    use_validity_start_time = EXCLUDED.use_validity_start_time,
    validity_start_time_modifiable = EXCLUDED.validity_start_time_modifiable,
    validity_start_time_offset = EXCLUDED.validity_start_time_offset,
    validity_start_date = EXCLUDED.validity_start_date,
    use_validity_end_time = EXCLUDED.use_validity_end_time,
    validity_end_time_modifiable = EXCLUDED.validity_end_time_modifiable,
    validity_end_time_offset = EXCLUDED.validity_end_time_offset,
    validity_end_date = EXCLUDED.validity_end_date,
    allowed_requests = EXCLUDED.allowed_requests,
    allow_renewal_before_expiration_days = EXCLUDED.allow_renewal_before_expiration_days,
    provider_id = EXCLUDED.provider_id,
    provider_config = EXCLUDED.provider_config;

-- name: SelectEndEntityProfile :one
SELECT
    sqlc.embed(eep),
    COALESCE((
        SELECT ARRAY_AGG(eepcp.certificate_profile_id ORDER BY eepcp.certificate_profile_id)
        FROM end_entity_profile_certificate_profiles eepcp
        WHERE eepcp.end_entity_profile_id = eep.id
    ), '{}')::uuid[] AS available_certificate_profile_ids,
    COALESCE((
        SELECT ARRAY_AGG(eepca.certificate_authority_id ORDER BY eepca.certificate_authority_id)
        FROM end_entity_profile_certificate_authorities eepca
        WHERE eepca.end_entity_profile_id = eep.id
    ), '{}')::uuid[] AS available_certificate_authority_ids,
    COALESCE((
        SELECT ARRAY_AGG(eepp.publisher_id ORDER BY eepp.publisher_id)
        FROM end_entity_profile_publishers eepp
        WHERE eepp.end_entity_profile_id = eep.id
    ), '{}')::uuid[] AS available_publisher_ids
FROM end_entity_profiles eep
WHERE eep.id = $1;

-- name: SelectEndEntityProfileByName :one
SELECT
    sqlc.embed(eep),
    COALESCE((
        SELECT ARRAY_AGG(eepcp.certificate_profile_id ORDER BY eepcp.certificate_profile_id)
        FROM end_entity_profile_certificate_profiles eepcp
        WHERE eepcp.end_entity_profile_id = eep.id
    ), '{}')::uuid[] AS available_certificate_profile_ids,
    COALESCE((
        SELECT ARRAY_AGG(eepca.certificate_authority_id ORDER BY eepca.certificate_authority_id)
        FROM end_entity_profile_certificate_authorities eepca
        WHERE eepca.end_entity_profile_id = eep.id
    ), '{}')::uuid[] AS available_certificate_authority_ids,
    COALESCE((
        SELECT ARRAY_AGG(eepp.publisher_id ORDER BY eepp.publisher_id)
        FROM end_entity_profile_publishers eepp
        WHERE eepp.end_entity_profile_id = eep.id
    ), '{}')::uuid[] AS available_publisher_ids
FROM end_entity_profiles eep
WHERE eep.name = $1;

-- name: UpdateEndEntityProfile :one
WITH updated_profile AS (
    UPDATE end_entity_profiles
    SET
        updated_at = NOW(),
        name = sqlc.arg(name),
        description = sqlc.arg(description),
        login_id_prefix = sqlc.arg(login_id_prefix),
        login_id_suffix = sqlc.arg(login_id_suffix),
        login_id_auto_generated = sqlc.arg(login_id_auto_generated),
        login_id_validation = sqlc.arg(login_id_validation),
        login_id_regex = sqlc.arg(login_id_regex),
        default_password = sqlc.arg(default_password),
        password_required = sqlc.arg(password_required),
        password_auto_generated = sqlc.arg(password_auto_generated),
        password_generation_charset = sqlc.arg(password_generation_charset),
        password_generation_length = sqlc.arg(password_generation_length),
        minimum_password_strength = sqlc.arg(minimum_password_strength),
        store_cleartext_password = sqlc.arg(store_cleartext_password),
        password_expiration = sqlc.arg(password_expiration),
        use_email = sqlc.arg(use_email),
        email_required = sqlc.arg(email_required),
        email_domain_modifiable = sqlc.arg(email_domain_modifiable),
        email_domain = sqlc.arg(email_domain),
        use_key_recoverable = sqlc.arg(use_key_recoverable),
        key_recoverable = sqlc.arg(key_recoverable),
        key_recoverable_required = sqlc.arg(key_recoverable_required),
        default_certificate_profile_id = sqlc.arg(default_certificate_profile_id),
        default_certificate_authority_id = sqlc.arg(default_certificate_authority_id),
        use_validity_start_time = sqlc.arg(use_validity_start_time),
        validity_start_time_modifiable = sqlc.arg(validity_start_time_modifiable),
        validity_start_time_offset = sqlc.arg(validity_start_time_offset),
        validity_start_date = sqlc.arg(validity_start_date),
        use_validity_end_time = sqlc.arg(use_validity_end_time),
        validity_end_time_modifiable = sqlc.arg(validity_end_time_modifiable),
        validity_end_time_offset = sqlc.arg(validity_end_time_offset),
        validity_end_date = sqlc.arg(validity_end_date),
        allowed_requests = sqlc.arg(allowed_requests),
        allow_renewal_before_expiration_days = sqlc.arg(allow_renewal_before_expiration_days),
        provider_id = sqlc.arg(provider_id),
        provider_config = sqlc.arg(provider_config)
    WHERE end_entity_profiles.id = sqlc.arg(id)
    RETURNING id
),
deleted_certificate_profiles AS (
    DELETE FROM end_entity_profile_certificate_profiles eepcp
    USING updated_profile
    WHERE eepcp.end_entity_profile_id = updated_profile.id
        AND sqlc.narg('field_mask')::jsonb ? 'available_certificate_profile_ids'
    RETURNING 1
),
inserted_certificate_profiles AS (
    INSERT INTO end_entity_profile_certificate_profiles (
        end_entity_profile_id,
        certificate_profile_id
    )
    SELECT updated_profile.id, certificate_profile_id
    FROM updated_profile
    CROSS JOIN LATERAL unnest(sqlc.arg('available_certificate_profile_ids')::uuid[]) AS certificate_profiles(certificate_profile_id)
    CROSS JOIN (SELECT COUNT(*) FROM deleted_certificate_profiles) AS deleted
    WHERE sqlc.narg('field_mask')::jsonb ? 'available_certificate_profile_ids'
    ON CONFLICT DO NOTHING
),
deleted_certificate_authorities AS (
    DELETE FROM end_entity_profile_certificate_authorities eepca
    USING updated_profile
    WHERE eepca.end_entity_profile_id = updated_profile.id
        AND sqlc.narg('field_mask')::jsonb ? 'available_certificate_authority_ids'
    RETURNING 1
),
inserted_certificate_authorities AS (
    INSERT INTO end_entity_profile_certificate_authorities (
        end_entity_profile_id,
        certificate_authority_id
    )
    SELECT updated_profile.id, certificate_authority_id
    FROM updated_profile
    CROSS JOIN LATERAL unnest(sqlc.arg('available_certificate_authority_ids')::uuid[]) AS certificate_authorities(certificate_authority_id)
    CROSS JOIN (SELECT COUNT(*) FROM deleted_certificate_authorities) AS deleted
    WHERE sqlc.narg('field_mask')::jsonb ? 'available_certificate_authority_ids'
    ON CONFLICT DO NOTHING
),
deleted_publishers AS (
    DELETE FROM end_entity_profile_publishers eepp
    USING updated_profile
    WHERE eepp.end_entity_profile_id = updated_profile.id
        AND sqlc.narg('field_mask')::jsonb ? 'available_publisher_ids'
    RETURNING 1
),
inserted_publishers AS (
    INSERT INTO end_entity_profile_publishers (
        end_entity_profile_id,
        publisher_id
    )
    SELECT updated_profile.id, publisher_id
    FROM updated_profile
    CROSS JOIN LATERAL unnest(sqlc.arg('available_publisher_ids')::uuid[]) AS publishers(publisher_id)
    CROSS JOIN (SELECT COUNT(*) FROM deleted_publishers) AS deleted
    WHERE sqlc.narg('field_mask')::jsonb ? 'available_publisher_ids'
    ON CONFLICT DO NOTHING
)
SELECT
    sqlc.embed(eep),
    COALESCE((
        SELECT ARRAY_AGG(eepcp.certificate_profile_id ORDER BY eepcp.certificate_profile_id)
        FROM end_entity_profile_certificate_profiles eepcp
        WHERE eepcp.end_entity_profile_id = eep.id
    ), '{}')::uuid[] AS available_certificate_profile_ids,
    COALESCE((
        SELECT ARRAY_AGG(eepca.certificate_authority_id ORDER BY eepca.certificate_authority_id)
        FROM end_entity_profile_certificate_authorities eepca
        WHERE eepca.end_entity_profile_id = eep.id
    ), '{}')::uuid[] AS available_certificate_authority_ids,
    COALESCE((
        SELECT ARRAY_AGG(eepp.publisher_id ORDER BY eepp.publisher_id)
        FROM end_entity_profile_publishers eepp
        WHERE eepp.end_entity_profile_id = eep.id
    ), '{}')::uuid[] AS available_publisher_ids
FROM end_entity_profiles eep
WHERE eep.id = sqlc.arg('id');

-- name: DeleteEndEntityProfile :exec
DELETE FROM end_entity_profiles WHERE id = $1;

-- name: MassInsertEndEntityProfileBatch :copyfrom
INSERT INTO end_entity_profiles (
    id,
    created_at,
    name,
    description,
    login_id_prefix,
    login_id_suffix,
    login_id_auto_generated,
    login_id_validation,
    login_id_regex,
    default_password,
    password_required,
    password_auto_generated,
    password_generation_charset,
    password_generation_length,
    minimum_password_strength,
    store_cleartext_password,
    password_expiration,
    use_email,
    email_required,
    email_domain_modifiable,
    email_domain,
    use_key_recoverable,
    key_recoverable,
    key_recoverable_required,
    default_certificate_profile_id,
    default_certificate_authority_id,
    use_validity_start_time,
    validity_start_time_modifiable,
    validity_start_time_offset,
    validity_start_date,
    use_validity_end_time,
    validity_end_time_modifiable,
    validity_end_time_offset,
    validity_end_date,
    allowed_requests,
    allow_renewal_before_expiration_days,
    provider_id,
    provider_config
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
    $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, $34,
    $35, $36, $37, $38
);

-- name: MassInsertEndEntityProfileCertificateProfiles :copyfrom
INSERT INTO end_entity_profile_certificate_profiles (
    end_entity_profile_id,
    certificate_profile_id
) VALUES (
    $1, $2
);

-- name: MassInsertEndEntityProfileCertificateAuthorities :copyfrom
INSERT INTO end_entity_profile_certificate_authorities (
    end_entity_profile_id,
    certificate_authority_id
) VALUES (
    $1, $2
);

-- name: MassInsertEndEntityProfilePublishers :copyfrom
INSERT INTO end_entity_profile_publishers (
    end_entity_profile_id,
    publisher_id
) VALUES (
    $1, $2
);
