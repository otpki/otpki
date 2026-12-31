-- name: MassInsertCertificateIDBatch :copyfrom
INSERT INTO certificate_ids (
  certificate_id,
  hash_algorithm,
  issuer_name_hash,
  issuer_key_hash,
  serial_number
) VALUES (
  $1, $2, $3, $4, $5
);

-- name: InsertCertificateIDs :execrows
-- sqlc:ignore-generation
-- Single-certificate CertID insert for the normal issuance path. Batch import
-- uses MassInsertCertificateIDBatch instead.
INSERT INTO certificate_ids (
  certificate_id,
  hash_algorithm,
  issuer_name_hash,
  issuer_key_hash,
  serial_number
)
SELECT
  c.certificate_id, c.hash_algorithm, c.issuer_name_hash, c.issuer_key_hash, c.serial_number
FROM (
  SELECT
    @certificate_id::uuid AS certificate_id,
    unnest(@hash_algorithms::integer[]) AS hash_algorithm,
    unnest(@issuer_name_hashes::bytea[]) AS issuer_name_hash,
    unnest(@issuer_key_hashes::bytea[]) AS issuer_key_hash,
    unnest(@serial_numbers::numeric[]) AS serial_number
) c
ON CONFLICT (tenant_id, hash_algorithm, issuer_name_hash, issuer_key_hash, serial_number) DO NOTHING;

-- name: SelectExistingCertificateIDKeys :many
SELECT
  ci.hash_algorithm,
  ci.issuer_name_hash,
  ci.issuer_key_hash,
  ci.serial_number
FROM certificate_ids ci
JOIN (
  SELECT
    unnest(@hash_algorithms::integer[]) AS hash_algorithm,
    unnest(@issuer_name_hashes::bytea[]) AS issuer_name_hash,
    unnest(@issuer_key_hashes::bytea[]) AS issuer_key_hash,
    unnest(@serial_numbers::numeric[]) AS serial_number
) input
  ON ci.hash_algorithm = input.hash_algorithm
 AND ci.issuer_name_hash = input.issuer_name_hash
 AND ci.issuer_key_hash = input.issuer_key_hash
 AND ci.serial_number = input.serial_number;
