-- name: InsertProtocolConfig :one
INSERT INTO protocol_configs (name, description, protocol_type, config_data)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: SelectProtocolConfig :one
SELECT * FROM protocol_configs
WHERE id = $1 AND protocol_type = $2;

-- name: SelectProtocolConfigByName :one
SELECT * FROM protocol_configs
WHERE protocol_type = $1 AND name = $2;

-- name: UpdateProtocolConfig :one
UPDATE protocol_configs
SET updated_at = NOW(), name = $2, description = $3, config_data = $4
WHERE id = $1 AND protocol_type = $5
RETURNING *;

-- name: DeleteProtocolConfig :execrows
DELETE FROM protocol_configs
WHERE id = $1 AND protocol_type = $2;
