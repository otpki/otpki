-- Modify "otpki_installations" table
ALTER TABLE "otpki_installations" DROP COLUMN "tenant_slug", DROP COLUMN "region", DROP COLUMN "display_name", DROP COLUMN "config_version", DROP COLUMN "created_at", DROP COLUMN "updated_at", ADD COLUMN "lifecycle_applied_generation" bigint NOT NULL DEFAULT 0, ADD COLUMN "lifecycle_failed" boolean NOT NULL DEFAULT false, ADD COLUMN "lifecycle_initialized" boolean NOT NULL DEFAULT false, ADD COLUMN "authorization_valid_until" timestamptz NULL, ADD COLUMN "public_origin" text NOT NULL DEFAULT '';
-- Modify "otpki_runtime" table
ALTER TABLE "otpki_runtime" DROP CONSTRAINT "otpki_runtime_region_key", ALTER COLUMN "region" SET DEFAULT 'standalone', ADD COLUMN "directory_id" text NOT NULL DEFAULT '', ADD COLUMN "authority_epoch" bigint NOT NULL DEFAULT 0;
-- Drop "otpki_endpoints" table
DROP TABLE "otpki_endpoints";
