-- name: SelectEndEntityCertificateBySerialNumber :one
SELECT
    sqlc.embed(c),
    ic.certificate_id AS issued_certificate_id,
    ic.end_entity_id,
    ic.protocol_used
FROM certificates c
INNER JOIN certificate_ids cid ON cid.certificate_id = c.id
INNER JOIN issued_certificates ic ON ic.certificate_id = c.id
WHERE cid.serial_number = $1
  AND ic.end_entity_id IS NOT NULL
ORDER BY c.created_at DESC
LIMIT 1;

-- name: SelectManyEndEntityCertificatesByEndEntityID :many
SELECT
    sqlc.embed(c),
    ic.certificate_id AS issued_certificate_id,
    ic.end_entity_id,
    ic.protocol_used
FROM certificates c
INNER JOIN issued_certificates ic ON ic.certificate_id = c.id
WHERE ic.end_entity_id = $1
ORDER BY c.created_at DESC;
