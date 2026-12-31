-- name: SelectTemplateMappingsByProtocolConfigID :many
SELECT * FROM msae_template_mappings WHERE msae_protocol_config_id = $1;

-- name: InsertTemplateMappings :copyfrom
INSERT INTO msae_template_mappings
    (
     msae_protocol_config_id,
     certificate_template_id,
     certificate_profile_id,
     end_entity_profile_id
    )
VALUES ($1, $2, $3, $4);

-- name: DeleteTemplateMappingsByProtocolConfigID :exec
DELETE FROM msae_template_mappings WHERE msae_protocol_config_id = $1;

-- name: DeleteTemplateMappingsByCertificateTemplateID :exec
DELETE FROM msae_template_mappings WHERE certificate_template_id = $1;

-- This is a 2nd step to updating the protocol config to ensure correct upsert of templatemappings
-- name: UpdateMSAEProtocolConfig :one
WITH updated_entity AS (
    UPDATE protocol_configs SET
    updated_at = NOW()
    WHERE protocol_configs.id = $1 AND protocol_configs.protocol_type = $2
    RETURNING id
),
-- Sync Junction Tables
del_exts AS (
  DELETE FROM msae_template_mappings j
  USING updated_entity up
  WHERE j.msae_protocol_config_id = up.id
    AND sqlc.narg('field_mask')::jsonb ? 'template_mapping'
  RETURNING 1
),
ins_exts AS (
  -- Zip the three by ordinal (lateral drops mappings on conflict)
  INSERT INTO msae_template_mappings (msae_protocol_config_id, certificate_template_id, end_entity_profile_id, certificate_profile_id)
  SELECT
    up.id,
    (sqlc.arg('certificate_template_id')::uuid[])[i],
    (sqlc.arg('end_entity_profile_id')::uuid[])[i],
    (sqlc.arg('certificate_profile_id')::uuid[])[i]
  FROM updated_entity up
  CROSS JOIN generate_subscripts(sqlc.arg('certificate_template_id')::uuid[], 1) AS i
  CROSS JOIN (SELECT count(*) FROM del_exts) _del  -- forces del_exts first
  WHERE sqlc.narg('field_mask')::jsonb ? 'template_mapping'
  ON CONFLICT DO NOTHING
)
-- Return the final updated profile
SELECT * FROM protocol_configs WHERE protocol_configs.id = $1;