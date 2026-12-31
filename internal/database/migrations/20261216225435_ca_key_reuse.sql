ALTER TABLE certificate_authorities ADD COLUMN reject_key_reuse boolean NOT NULL DEFAULT false;
ALTER TABLE certificate_authorities ADD COLUMN enforce_unique_public_keys boolean NOT NULL DEFAULT false;
ALTER TABLE certificate_authorities ADD CONSTRAINT certificate_authorities_key_reuse_persistence_check CHECK (NOT ((reject_key_reuse OR enforce_unique_public_keys) AND ephemeral_certificate));
ALTER TABLE certificates ADD COLUMN public_key_hash text;
CREATE INDEX certificates_tenant_id_provider_id_public_key_hash_idx ON certificates (tenant_id, provider_id, public_key_hash);
