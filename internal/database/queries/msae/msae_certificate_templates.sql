-- name: InsertMSAECertificateTemplate :copyfrom
INSERT INTO msae_certificate_templates
    (
     protocol_config_id,
     name,
     display_name,
     common_name,
     distinguished_name,
     when_created,
     when_changed,
     oid,
     version,
     schema_version,
     certificate_application_policies,
     ra_application_policies,
     critical_extensions,
     extended_key_usage,
     validity_period,
     renewal_period,
     key_usage,
     default_key_spec,
     certificate_template_flags,
     certificate_template_name_flags,
     certificate_template_enrollment_flags,
     private_key_flags,
     minimum_key_size,
     default_csps
    )
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24);

-- name: SelectCertificateTemplate :one
SELECT * FROM msae_certificate_templates WHERE id = $1;

-- name: SelectManyCertificateTemplatesByProtocolConfigID :many
SELECT * FROM msae_certificate_templates WHERE protocol_config_id = $1;

-- name: SelectManyCertificateTemplates :many
SELECT * FROM msae_certificate_templates WHERE id = ANY($1::uuid[]);

-- name: SelectAllOrphanedCertificateTemplates :many
SELECT * FROM msae_certificate_templates WHERE protocol_config_id IS NULL;

-- name: DeleteCertificateTemplate :exec
DELETE FROM msae_certificate_templates WHERE id = $1;

-- name: DeleteCertificateTemplatesByProtocolConfigID :exec
DELETE FROM msae_certificate_templates WHERE protocol_config_id = $1;

-- name: UpdateCertificateTemplate :one
UPDATE msae_certificate_templates
SET
    updated_at = NOW(),
    name                                    = $2,
    display_name                            = $3,
    common_name                             = $4,
    distinguished_name                      = $5,
    when_created                            = $6,
    when_changed                            = $7,
    oid                                     = $8,
    version                                 = $9,
    schema_version                          = $10,
    certificate_application_policies        = $11,
    ra_application_policies                 = $12,
    critical_extensions                     = $13,
    extended_key_usage                      = $14,
    validity_period                         = $15,
    renewal_period                          = $16,
    key_usage                               = $17,
    default_key_spec                        = $18,
    certificate_template_flags              = $19,
    certificate_template_name_flags         = $20,
    certificate_template_enrollment_flags   = $21,
    private_key_flags                       = $22,
    minimum_key_size                        = $23,
    default_csps                            = $24
WHERE id = $1
RETURNING *;

-- name: UpdateCertificateTemplateProtocolID :one
UPDATE msae_certificate_templates
SET
    updated_at = NOW(),
    protocol_config_id = $2
WHERE id = $1
RETURNING *;
