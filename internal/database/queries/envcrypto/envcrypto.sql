-- name: SelectEnvCryptoWrappedDEK :one
SELECT wrapped_dek FROM envcrypto_config WHERE id = 1;

-- name: SelectOrInsertEnvCryptoWrappedDEK :one
INSERT INTO envcrypto_config (id, wrapped_dek)
VALUES (1, $1)
ON CONFLICT (tenant_id, id) DO UPDATE
SET wrapped_dek = envcrypto_config.wrapped_dek
RETURNING wrapped_dek;
