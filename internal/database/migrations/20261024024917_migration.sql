-- Create domain type "otpki_tenant_id"
CREATE DOMAIN "otpki_tenant_id" AS uuid DEFAULT (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid NOT NULL;
-- Create "otpki_runtime" table
CREATE TABLE "otpki_runtime" (
  "id" integer NOT NULL,
  "mode" text NOT NULL,
  "region" text NOT NULL,
  "schema_version" integer NOT NULL DEFAULT 1,
  PRIMARY KEY ("id"),
  CONSTRAINT "otpki_runtime_region_key" UNIQUE ("region"),
  CONSTRAINT "otpki_runtime_id_check" CHECK (id = 1),
  CONSTRAINT "otpki_runtime_mode_check" CHECK (mode = ANY (ARRAY['standalone'::text, 'saas'::text])),
  CONSTRAINT "otpki_runtime_schema_version_check" CHECK (schema_version = 1)
);
-- Create "otpki_installations" table
CREATE TABLE "otpki_installations" (
  "tenant_id" uuid NOT NULL,
  "id" uuid NOT NULL,
  "tenant_slug" text NOT NULL,
  "region" text NOT NULL,
  "state" text NOT NULL,
  "display_name" text NOT NULL DEFAULT '',
  "config_version" bigint NOT NULL DEFAULT 1,
  "lifecycle_generation" bigint NOT NULL DEFAULT 0,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("tenant_id"),
  CONSTRAINT "otpki_installations_id_key" UNIQUE ("id"),
  CONSTRAINT "otpki_installations_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "otpki_installations_region_fkey" FOREIGN KEY ("region") REFERENCES "otpki_runtime" ("region") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "otpki_installations_state_check" CHECK (state = ANY (ARRAY['provisioning'::text, 'active'::text, 'suspended'::text, 'retired'::text, 'disabled'::text]))
);
-- Create index "otpki_installations_active" to table: "otpki_installations"
CREATE INDEX "otpki_installations_active" ON "otpki_installations" ("state", "id");
-- Create "acme_accounts" table
CREATE TABLE "acme_accounts" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "status" integer NOT NULL,
  "contacts" text[] NULL,
  "tos_agreed" boolean NOT NULL,
  "jwk_json" jsonb NOT NULL,
  "jwk_hash" bytea NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "acme_accounts_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "acme_accounts_tenant_id_jwk_hash_key" UNIQUE ("tenant_id", "jwk_hash"),
  CONSTRAINT "acme_accounts_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION
);
-- Create index "acme_accounts_tenant_id_status_idx" to table: "acme_accounts"
CREATE INDEX "acme_accounts_tenant_id_status_idx" ON "acme_accounts" ("tenant_id", "status");
-- Enable and enforce row-level security for "acme_accounts" table
ALTER TABLE "acme_accounts" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "acme_accounts" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "acme_accounts" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "acme_authorizations" table
CREATE TABLE "acme_authorizations" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "account_id" bigint NOT NULL,
  "identifier_type" text NOT NULL,
  "identifier_value" text NOT NULL,
  "wildcard" boolean NOT NULL DEFAULT false,
  "attested_key_fingerprint" bytea NULL,
  "attestation_format" text NULL,
  "validation_policy_hash" bytea NULL,
  "status" integer NOT NULL,
  "expires_at" timestamptz NULL,
  "error_json" jsonb NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "acme_authorizations_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "acme_authorizations_tenant_id_account_id_fkey" FOREIGN KEY ("tenant_id", "account_id") REFERENCES "acme_accounts" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "acme_authorizations_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION
);
-- Create index "acme_authorizations_tenant_id_account_id_idx" to table: "acme_authorizations"
CREATE INDEX "acme_authorizations_tenant_id_account_id_idx" ON "acme_authorizations" ("tenant_id", "account_id");
-- Create index "acme_authorizations_tenant_id_status_idx" to table: "acme_authorizations"
CREATE INDEX "acme_authorizations_tenant_id_status_idx" ON "acme_authorizations" ("tenant_id", "status");
-- Enable and enforce row-level security for "acme_authorizations" table
ALTER TABLE "acme_authorizations" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "acme_authorizations" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "acme_authorizations" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "acme_challenges" table
CREATE TABLE "acme_challenges" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "account_id" bigint NOT NULL,
  "authorization_id" bigint NOT NULL,
  "challenge_type" integer NOT NULL,
  "status" integer NOT NULL,
  "error_type" integer NULL,
  "validated_at" timestamptz NULL,
  "error_json" jsonb NULL,
  "token" text NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "acme_challenges_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "acme_challenges_tenant_id_account_id_fkey" FOREIGN KEY ("tenant_id", "account_id") REFERENCES "acme_accounts" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "acme_challenges_tenant_id_authorization_id_fkey" FOREIGN KEY ("tenant_id", "authorization_id") REFERENCES "acme_authorizations" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "acme_challenges_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION
);
-- Create index "acme_challenges_tenant_id_account_id_idx" to table: "acme_challenges"
CREATE INDEX "acme_challenges_tenant_id_account_id_idx" ON "acme_challenges" ("tenant_id", "account_id");
-- Create index "acme_challenges_tenant_id_authorization_id_idx" to table: "acme_challenges"
CREATE INDEX "acme_challenges_tenant_id_authorization_id_idx" ON "acme_challenges" ("tenant_id", "authorization_id");
-- Create index "acme_challenges_tenant_id_status_idx" to table: "acme_challenges"
CREATE INDEX "acme_challenges_tenant_id_status_idx" ON "acme_challenges" ("tenant_id", "status");
-- Enable and enforce row-level security for "acme_challenges" table
ALTER TABLE "acme_challenges" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "acme_challenges" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "acme_challenges" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "acme_orders" table
CREATE TABLE "acme_orders" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "account_id" bigint NOT NULL,
  "status" integer NOT NULL,
  "certificate_der" bytea NULL,
  "certificate_chain_der" bytea[] NOT NULL DEFAULT '{}',
  "ari_identifier" text NULL,
  "replaces_order_id" bigint NULL,
  "enrollment_request_id" uuid NULL,
  "expires_at" timestamptz NULL,
  "not_before" timestamptz NULL,
  "not_after" timestamptz NULL,
  "error_json" jsonb NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "acme_orders_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "acme_orders_tenant_id_account_id_fkey" FOREIGN KEY ("tenant_id", "account_id") REFERENCES "acme_accounts" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "acme_orders_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "acme_orders_tenant_id_replaces_order_id_fkey" FOREIGN KEY ("tenant_id", "replaces_order_id") REFERENCES "acme_orders" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION
);
-- Create index "acme_orders_tenant_id_account_id_idx" to table: "acme_orders"
CREATE INDEX "acme_orders_tenant_id_account_id_idx" ON "acme_orders" ("tenant_id", "account_id");
-- Create index "acme_orders_tenant_id_replaces_order_id_idx" to table: "acme_orders"
CREATE INDEX "acme_orders_tenant_id_replaces_order_id_idx" ON "acme_orders" ("tenant_id", "replaces_order_id") WHERE (replaces_order_id IS NOT NULL);
-- Create index "acme_orders_tenant_id_replaces_order_id_idx1" to table: "acme_orders"
CREATE UNIQUE INDEX "acme_orders_tenant_id_replaces_order_id_idx1" ON "acme_orders" ("tenant_id", "replaces_order_id") WHERE ((replaces_order_id IS NOT NULL) AND (status <> 5));
-- Create index "acme_orders_tenant_id_status_idx" to table: "acme_orders"
CREATE INDEX "acme_orders_tenant_id_status_idx" ON "acme_orders" ("tenant_id", "status");
-- Create index "idx_acme_orders_ari_identifier" to table: "acme_orders"
CREATE UNIQUE INDEX "idx_acme_orders_ari_identifier" ON "acme_orders" ("tenant_id", "ari_identifier") WHERE (ari_identifier IS NOT NULL);
-- Enable and enforce row-level security for "acme_orders" table
ALTER TABLE "acme_orders" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "acme_order_authorizations" table
CREATE TABLE "acme_order_authorizations" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "order_id" bigint NOT NULL,
  "authorization_id" bigint NOT NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("tenant_id", "order_id", "authorization_id"),
  CONSTRAINT "acme_order_authorizations_tenant_id_authorization_id_fkey" FOREIGN KEY ("tenant_id", "authorization_id") REFERENCES "acme_authorizations" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "acme_order_authorizations_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "acme_order_authorizations_tenant_id_order_id_fkey" FOREIGN KEY ("tenant_id", "order_id") REFERENCES "acme_orders" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "acme_order_authorizations_tenant_id_authorization_id_idx" to table: "acme_order_authorizations"
CREATE INDEX "acme_order_authorizations_tenant_id_authorization_id_idx" ON "acme_order_authorizations" ("tenant_id", "authorization_id");
-- Enable and enforce row-level security for "acme_order_authorizations" table
ALTER TABLE "acme_order_authorizations" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "acme_order_authorizations" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "acme_order_authorizations" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "acme_orders" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "acme_orders" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "generate_uuid" function
CREATE FUNCTION "generate_uuid" () RETURNS uuid LANGUAGE sql PARALLEL SAFE AS $$
select encode(set_bit(set_bit(overlay(uuid_send(gen_random_uuid()) placing
                                      substring(int8send(floor(extract(epoch from clock_timestamp()) * 1000)::bigint)
                                                from 3) from 1 for 6), 52, 1), 53, 1), 'hex')::uuid;
$$;
-- Create "approval_profiles" table
CREATE TABLE "approval_profiles" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "name" text NOT NULL,
  "description" text NOT NULL,
  "num_approvals_required" integer NOT NULL DEFAULT 1,
  PRIMARY KEY ("id"),
  CONSTRAINT "approval_profiles_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "approval_profiles_tenant_id_name_key" UNIQUE ("tenant_id", "name"),
  CONSTRAINT "approval_profiles_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "approval_profiles_name_check" CHECK (length(TRIM(BOTH FROM name)) > 0)
);
-- Enable and enforce row-level security for "approval_profiles" table
ALTER TABLE "approval_profiles" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "groups" table
CREATE TABLE "groups" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "name" text NOT NULL,
  "description" text NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "groups_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "groups_tenant_id_name_key" UNIQUE ("tenant_id", "name"),
  CONSTRAINT "groups_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "groups_name_check" CHECK (length(TRIM(BOTH FROM name)) > 0)
);
-- Enable and enforce row-level security for "groups" table
ALTER TABLE "groups" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "approval_profile_groups" table
CREATE TABLE "approval_profile_groups" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "approval_profile_id" uuid NOT NULL,
  "group_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "approval_profile_id", "group_id"),
  CONSTRAINT "approval_profile_groups_tenant_id_approval_profile_id_fkey" FOREIGN KEY ("tenant_id", "approval_profile_id") REFERENCES "approval_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "approval_profile_groups_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "approval_profile_groups_tenant_id_group_id_fkey" FOREIGN KEY ("tenant_id", "group_id") REFERENCES "groups" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "approval_profile_groups_tenant_id_group_id_idx" to table: "approval_profile_groups"
CREATE INDEX "approval_profile_groups_tenant_id_group_id_idx" ON "approval_profile_groups" ("tenant_id", "group_id");
-- Enable and enforce row-level security for "approval_profile_groups" table
ALTER TABLE "approval_profile_groups" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "approval_profile_groups" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "approval_profile_groups" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "roles" table
CREATE TABLE "roles" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "name" text NOT NULL,
  "description" text NOT NULL,
  "system_role" boolean NOT NULL DEFAULT false,
  "source" integer NOT NULL DEFAULT 0,
  PRIMARY KEY ("tenant_id", "id"),
  CONSTRAINT "roles_tenant_id_name_key" UNIQUE ("tenant_id", "name"),
  CONSTRAINT "roles_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "roles_name_check" CHECK (length(TRIM(BOTH FROM name)) > 0)
);
-- Create index "roles_tenant_id_system_role_idx" to table: "roles"
CREATE INDEX "roles_tenant_id_system_role_idx" ON "roles" ("tenant_id", "system_role");
-- Enable and enforce row-level security for "roles" table
ALTER TABLE "roles" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "approval_profile_roles" table
CREATE TABLE "approval_profile_roles" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "approval_profile_id" uuid NOT NULL,
  "role_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "approval_profile_id", "role_id"),
  CONSTRAINT "approval_profile_roles_tenant_id_approval_profile_id_fkey" FOREIGN KEY ("tenant_id", "approval_profile_id") REFERENCES "approval_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "approval_profile_roles_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "approval_profile_roles_tenant_id_role_id_fkey" FOREIGN KEY ("tenant_id", "role_id") REFERENCES "roles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "approval_profile_roles_tenant_id_role_id_idx" to table: "approval_profile_roles"
CREATE INDEX "approval_profile_roles_tenant_id_role_id_idx" ON "approval_profile_roles" ("tenant_id", "role_id");
-- Enable and enforce row-level security for "approval_profile_roles" table
ALTER TABLE "approval_profile_roles" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "approval_profile_roles" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "approval_profile_roles" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "users" table
CREATE TABLE "users" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "username" text NOT NULL,
  "first_name" text NOT NULL,
  "last_name" text NOT NULL,
  "email" text NOT NULL,
  "description" text NOT NULL,
  "disabled" boolean NOT NULL,
  "is_system_user" boolean NOT NULL,
  "oidc_issuer" text NOT NULL,
  "oidc_subject" text NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "users_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "users_tenant_id_username_key" UNIQUE ("tenant_id", "username"),
  CONSTRAINT "users_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "users_username_check" CHECK (length(TRIM(BOTH FROM username)) > 0)
);
-- Create index "users_tenant_id_disabled_idx" to table: "users"
CREATE INDEX "users_tenant_id_disabled_idx" ON "users" ("tenant_id", "disabled");
-- Create index "users_tenant_id_email_idx" to table: "users"
CREATE INDEX "users_tenant_id_email_idx" ON "users" ("tenant_id", "email") WHERE (email <> ''::text);
-- Create index "users_tenant_id_oidc_subject_oidc_issuer_idx" to table: "users"
CREATE UNIQUE INDEX "users_tenant_id_oidc_subject_oidc_issuer_idx" ON "users" ("tenant_id", "oidc_subject", "oidc_issuer") WHERE ((oidc_subject <> ''::text) AND (oidc_issuer <> ''::text));
-- Enable and enforce row-level security for "users" table
ALTER TABLE "users" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "approval_profile_users" table
CREATE TABLE "approval_profile_users" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "approval_profile_id" uuid NOT NULL,
  "user_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "approval_profile_id", "user_id"),
  CONSTRAINT "approval_profile_users_tenant_id_approval_profile_id_fkey" FOREIGN KEY ("tenant_id", "approval_profile_id") REFERENCES "approval_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "approval_profile_users_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "approval_profile_users_tenant_id_user_id_fkey" FOREIGN KEY ("tenant_id", "user_id") REFERENCES "users" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "approval_profile_users_tenant_id_user_id_idx" to table: "approval_profile_users"
CREATE INDEX "approval_profile_users_tenant_id_user_id_idx" ON "approval_profile_users" ("tenant_id", "user_id");
-- Enable and enforce row-level security for "approval_profile_users" table
ALTER TABLE "approval_profile_users" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "approval_profile_users" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "approval_profile_users" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "approval_profiles" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "approval_profiles" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "key_storage_configs" table
CREATE TABLE "key_storage_configs" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "name" text NOT NULL,
  "description" text NOT NULL,
  "key_driver_type" text NOT NULL,
  "config_data" bytea NULL,
  "plugin_data" bytea NULL,
  "enable_activation" boolean NOT NULL,
  "auto_activation" boolean NOT NULL,
  "auto_activation_code" bytea NOT NULL,
  "verify_activation" boolean NOT NULL,
  "activation_code_to_verify" text NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "key_storage_configs_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "key_storage_configs_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "key_storage_configs_key_driver_type_check" CHECK (key_driver_type ~ '^[a-z][a-z0-9._-]*$'::text)
);
-- Create index "key_storage_configs_tenant_id_key_driver_type_idx" to table: "key_storage_configs"
CREATE INDEX "key_storage_configs_tenant_id_key_driver_type_idx" ON "key_storage_configs" ("tenant_id", "key_driver_type");
-- Create index "key_storage_configs_tenant_id_name_idx" to table: "key_storage_configs"
CREATE INDEX "key_storage_configs_tenant_id_name_idx" ON "key_storage_configs" ("tenant_id", "name");
-- Enable and enforce row-level security for "key_storage_configs" table
ALTER TABLE "key_storage_configs" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "keys" table
CREATE TABLE "keys" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "name" text NOT NULL,
  "description" text NOT NULL,
  "key_type" integer NOT NULL,
  "key_config_data" bytea NULL,
  "key_storage_config_id" uuid NOT NULL,
  "key_driver_type" text NOT NULL,
  "public_key_data" bytea NOT NULL,
  "public_key_hash" text NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "keys_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "keys_tenant_id_name_key" UNIQUE ("tenant_id", "name"),
  CONSTRAINT "keys_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "keys_tenant_id_key_storage_config_id_fkey" FOREIGN KEY ("tenant_id", "key_storage_config_id") REFERENCES "key_storage_configs" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "keys_key_driver_type_check" CHECK (key_driver_type ~ '^[a-z][a-z0-9._-]*$'::text)
);
-- Create index "keys_tenant_id_key_driver_type_idx" to table: "keys"
CREATE INDEX "keys_tenant_id_key_driver_type_idx" ON "keys" ("tenant_id", "key_driver_type");
-- Create index "keys_tenant_id_key_storage_config_id_idx" to table: "keys"
CREATE INDEX "keys_tenant_id_key_storage_config_id_idx" ON "keys" ("tenant_id", "key_storage_config_id");
-- Create index "keys_tenant_id_public_key_hash_idx" to table: "keys"
CREATE INDEX "keys_tenant_id_public_key_hash_idx" ON "keys" ("tenant_id", "public_key_hash");
-- Enable and enforce row-level security for "keys" table
ALTER TABLE "keys" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "certificate_profiles" table
CREATE TABLE "certificate_profiles" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "name" text NOT NULL,
  "description" text NOT NULL,
  "purpose" integer NOT NULL,
  "validity_duration" interval NOT NULL,
  "validity_end_date" timestamptz NOT NULL,
  "validity_offset" interval NOT NULL,
  "allow_validity_override" boolean NOT NULL,
  "allow_expired_validity_end_date" boolean NOT NULL,
  "forbidden_expiration_days" integer[] NOT NULL DEFAULT '{}',
  "expiration_adjustment_direction" integer NOT NULL DEFAULT 0,
  "ephemeral_certificate" boolean NOT NULL DEFAULT false,
  "add_edit_end_entity_approval_profile_id" uuid NULL,
  "revocation_approval_profile_id" uuid NULL,
  "key_recovery_approval_profile_id" uuid NULL,
  "provider_id" text NOT NULL,
  "provider_config" bytea NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "certificate_profiles_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "certificate_profiles_tenant_id_name_key" UNIQUE ("tenant_id", "name"),
  CONSTRAINT "certificate_profiles_tenant_id_add_edit_end_entity_approva_fkey" FOREIGN KEY ("tenant_id", "add_edit_end_entity_approval_profile_id") REFERENCES "approval_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_profiles_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_profiles_tenant_id_key_recovery_approval_profi_fkey" FOREIGN KEY ("tenant_id", "key_recovery_approval_profile_id") REFERENCES "approval_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_profiles_tenant_id_revocation_approval_profile_fkey" FOREIGN KEY ("tenant_id", "revocation_approval_profile_id") REFERENCES "approval_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_profiles_name_check" CHECK ((length(TRIM(BOTH FROM name)) >= 3) AND (length(TRIM(BOTH FROM name)) <= 64)),
  CONSTRAINT "certificate_profiles_provider_id_check" CHECK (provider_id ~ '^[a-z][a-z0-9._-]*$'::text),
  CONSTRAINT "certificate_profiles_purpose_check" CHECK (purpose > 0)
);
-- Create index "certificate_profiles_tenant_id_provider_id_idx" to table: "certificate_profiles"
CREATE INDEX "certificate_profiles_tenant_id_provider_id_idx" ON "certificate_profiles" ("tenant_id", "provider_id");
-- Create index "certificate_profiles_tenant_id_purpose_idx" to table: "certificate_profiles"
CREATE INDEX "certificate_profiles_tenant_id_purpose_idx" ON "certificate_profiles" ("tenant_id", "purpose");
-- Enable and enforce row-level security for "certificate_profiles" table
ALTER TABLE "certificate_profiles" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "certificate_authorities" table
CREATE TABLE "certificate_authorities" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "name" text NOT NULL,
  "description" text NOT NULL,
  "status" integer NOT NULL,
  "key" uuid NULL,
  "alternative_key" uuid NULL,
  "rollover_key" uuid NULL,
  "rollover_alternative_key" uuid NULL,
  "issuer" integer NOT NULL,
  "issuer_certificate_authority_id" uuid NULL,
  "certificate_profile_id" uuid NOT NULL,
  "ephemeral_end_entity" boolean NOT NULL,
  "ephemeral_certificate" boolean NOT NULL,
  "leave_end_entity_unfinished" boolean NOT NULL,
  "add_edit_end_entity_approval_profile_id" uuid NULL,
  "revocation_approval_profile_id" uuid NULL,
  "ca_activation_approval_profile_id" uuid NULL,
  "key_recovery_approval_profile_id" uuid NULL,
  "revocation_reason" text NOT NULL,
  "revoked_at" timestamptz NULL,
  "provider_id" text NOT NULL,
  "provider_config" bytea NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "certificate_authorities_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "certificate_authorities_tenant_id_name_key" UNIQUE ("tenant_id", "name"),
  CONSTRAINT "certificate_authorities_tenant_id_add_edit_end_entity_appr_fkey" FOREIGN KEY ("tenant_id", "add_edit_end_entity_approval_profile_id") REFERENCES "approval_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_authorities_tenant_id_alternative_key_fkey" FOREIGN KEY ("tenant_id", "alternative_key") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "certificate_authorities_tenant_id_ca_activation_approval_p_fkey" FOREIGN KEY ("tenant_id", "ca_activation_approval_profile_id") REFERENCES "approval_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_authorities_tenant_id_certificate_profile_id_fkey" FOREIGN KEY ("tenant_id", "certificate_profile_id") REFERENCES "certificate_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "certificate_authorities_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_authorities_tenant_id_issuer_certificate_autho_fkey" FOREIGN KEY ("tenant_id", "issuer_certificate_authority_id") REFERENCES "certificate_authorities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT DEFERRABLE,
  CONSTRAINT "certificate_authorities_tenant_id_key_fkey" FOREIGN KEY ("tenant_id", "key") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "certificate_authorities_tenant_id_key_recovery_approval_pr_fkey" FOREIGN KEY ("tenant_id", "key_recovery_approval_profile_id") REFERENCES "approval_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_authorities_tenant_id_revocation_approval_prof_fkey" FOREIGN KEY ("tenant_id", "revocation_approval_profile_id") REFERENCES "approval_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_authorities_tenant_id_rollover_alternative_key_fkey" FOREIGN KEY ("tenant_id", "rollover_alternative_key") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "certificate_authorities_tenant_id_rollover_key_fkey" FOREIGN KEY ("tenant_id", "rollover_key") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "certificate_authorities_check" CHECK (((issuer = 2) AND (issuer_certificate_authority_id IS NOT NULL)) OR ((issuer <> 2) AND (issuer_certificate_authority_id IS NULL))),
  CONSTRAINT "certificate_authorities_check1" CHECK ((issuer_certificate_authority_id IS NULL) OR (issuer_certificate_authority_id <> id)),
  CONSTRAINT "certificate_authorities_check2" CHECK (((status = 6) AND (revoked_at IS NOT NULL)) OR ((status <> 6) AND (revoked_at IS NULL))),
  CONSTRAINT "certificate_authorities_name_check" CHECK ((length(TRIM(BOTH FROM name)) >= 3) AND (length(TRIM(BOTH FROM name)) <= 64)),
  CONSTRAINT "certificate_authorities_provider_id_check" CHECK (provider_id ~ '^[a-z][a-z0-9._-]*$'::text)
);
-- Create index "certificate_authorities_tenant_id_issuer_certificate_author_idx" to table: "certificate_authorities"
CREATE INDEX "certificate_authorities_tenant_id_issuer_certificate_author_idx" ON "certificate_authorities" ("tenant_id", "issuer_certificate_authority_id") WHERE (issuer_certificate_authority_id IS NOT NULL);
-- Create index "certificate_authorities_tenant_id_key_idx" to table: "certificate_authorities"
CREATE INDEX "certificate_authorities_tenant_id_key_idx" ON "certificate_authorities" ("tenant_id", "key");
-- Create index "certificate_authorities_tenant_id_provider_id_idx" to table: "certificate_authorities"
CREATE INDEX "certificate_authorities_tenant_id_provider_id_idx" ON "certificate_authorities" ("tenant_id", "provider_id");
-- Create index "certificate_authorities_tenant_id_status_idx" to table: "certificate_authorities"
CREATE INDEX "certificate_authorities_tenant_id_status_idx" ON "certificate_authorities" ("tenant_id", "status");
-- Enable and enforce row-level security for "certificate_authorities" table
ALTER TABLE "certificate_authorities" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "certificate_authorities" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "certificate_authorities" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "certificates" table
CREATE TABLE "certificates" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "provider_id" text NOT NULL,
  "provider_metadata" bytea NOT NULL,
  "format" text NOT NULL,
  "data" bytea NOT NULL,
  "fingerprint_sha256" bytea NOT NULL,
  "fingerprint_sha1" bytea NOT NULL,
  "display_name" text NOT NULL,
  "serial_display" text NOT NULL,
  "subject_display" text NOT NULL,
  "issuer_display" text NOT NULL,
  "serial_number_numeric" numeric NULL,
  "not_before" timestamptz NULL,
  "not_after" timestamptz NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "certificates_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "certificates_tenant_id_id_provider_id_key" UNIQUE ("tenant_id", "id", "provider_id"),
  CONSTRAINT "certificates_tenant_id_provider_id_fingerprint_sha256_key" UNIQUE ("tenant_id", "provider_id", "fingerprint_sha256"),
  CONSTRAINT "certificates_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificates_check" CHECK ((not_before IS NULL) OR (not_after IS NULL) OR (not_before <= not_after)),
  CONSTRAINT "certificates_data_check" CHECK (octet_length(data) > 0),
  CONSTRAINT "certificates_fingerprint_sha1_check" CHECK (octet_length(fingerprint_sha1) = 20),
  CONSTRAINT "certificates_fingerprint_sha256_check" CHECK (octet_length(fingerprint_sha256) = 32),
  CONSTRAINT "certificates_format_check" CHECK (length(TRIM(BOTH FROM format)) > 0),
  CONSTRAINT "certificates_provider_id_check" CHECK (provider_id ~ '^[a-z][a-z0-9._-]*$'::text)
);
-- Create index "certificates_tenant_id_created_at_idx" to table: "certificates"
CREATE INDEX "certificates_tenant_id_created_at_idx" ON "certificates" ("tenant_id", "created_at" DESC);
-- Create index "certificates_tenant_id_fingerprint_sha1_idx" to table: "certificates"
CREATE INDEX "certificates_tenant_id_fingerprint_sha1_idx" ON "certificates" ("tenant_id", "fingerprint_sha1");
-- Create index "certificates_tenant_id_not_after_idx" to table: "certificates"
CREATE INDEX "certificates_tenant_id_not_after_idx" ON "certificates" ("tenant_id", "not_after") WHERE (not_after IS NOT NULL);
-- Create index "certificates_tenant_id_provider_id_idx" to table: "certificates"
CREATE INDEX "certificates_tenant_id_provider_id_idx" ON "certificates" ("tenant_id", "provider_id");
-- Create index "certificates_tenant_id_serial_display_idx" to table: "certificates"
CREATE INDEX "certificates_tenant_id_serial_display_idx" ON "certificates" ("tenant_id", "serial_display");
-- Create index "certificates_tenant_id_updated_at_id_idx" to table: "certificates"
CREATE INDEX "certificates_tenant_id_updated_at_id_idx" ON "certificates" ("tenant_id", "updated_at", "id");
-- Enable and enforce row-level security for "certificates" table
ALTER TABLE "certificates" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "certificate_authority_certificates" table
CREATE TABLE "certificate_authority_certificates" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "certificate_id" uuid NOT NULL,
  "certificate_authority_id" uuid NOT NULL,
  "generation" bigint NULL,
  "key_id" uuid NULL,
  "alternative_key_id" uuid NULL,
  "activated_at" timestamptz NULL,
  "retired_at" timestamptz NULL,
  PRIMARY KEY ("tenant_id", "certificate_id"),
  CONSTRAINT "certificate_authority_certifi_tenant_id_alternative_key_id_fkey" FOREIGN KEY ("tenant_id", "alternative_key_id") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "certificate_authority_certifi_tenant_id_certificate_author_fkey" FOREIGN KEY ("tenant_id", "certificate_authority_id") REFERENCES "certificate_authorities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "certificate_authority_certificate_tenant_id_certificate_id_fkey" FOREIGN KEY ("tenant_id", "certificate_id") REFERENCES "certificates" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "certificate_authority_certificates_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_authority_certificates_tenant_id_key_id_fkey" FOREIGN KEY ("tenant_id", "key_id") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "certificate_authority_certificates_check" CHECK (((generation IS NULL) AND (key_id IS NULL) AND (alternative_key_id IS NULL) AND (activated_at IS NULL) AND (retired_at IS NULL)) OR ((generation > 0) AND ((retired_at IS NULL) OR (activated_at IS NOT NULL))))
);
-- Create index "certificate_authority_certifi_tenant_id_certificate_author_idx1" to table: "certificate_authority_certificates"
CREATE UNIQUE INDEX "certificate_authority_certifi_tenant_id_certificate_author_idx1" ON "certificate_authority_certificates" ("tenant_id", "certificate_authority_id") WHERE ((generation IS NOT NULL) AND (activated_at IS NOT NULL) AND (retired_at IS NULL));
-- Create index "certificate_authority_certifi_tenant_id_certificate_author_idx2" to table: "certificate_authority_certificates"
CREATE UNIQUE INDEX "certificate_authority_certifi_tenant_id_certificate_author_idx2" ON "certificate_authority_certificates" ("tenant_id", "certificate_authority_id") WHERE ((generation IS NOT NULL) AND (activated_at IS NULL) AND (retired_at IS NULL));
-- Create index "certificate_authority_certifi_tenant_id_certificate_author_idx3" to table: "certificate_authority_certificates"
CREATE INDEX "certificate_authority_certifi_tenant_id_certificate_author_idx3" ON "certificate_authority_certificates" ("tenant_id", "certificate_authority_id", "generation" DESC) WHERE (generation IS NOT NULL);
-- Create index "certificate_authority_certifi_tenant_id_certificate_authori_idx" to table: "certificate_authority_certificates"
CREATE UNIQUE INDEX "certificate_authority_certifi_tenant_id_certificate_authori_idx" ON "certificate_authority_certificates" ("tenant_id", "certificate_authority_id", "generation") WHERE (generation IS NOT NULL);
-- Create index "certificate_authority_certificates_tenant_id_key_id_idx" to table: "certificate_authority_certificates"
CREATE INDEX "certificate_authority_certificates_tenant_id_key_id_idx" ON "certificate_authority_certificates" ("tenant_id", "key_id") WHERE (key_id IS NOT NULL);
-- Enable and enforce row-level security for "certificate_authority_certificates" table
ALTER TABLE "certificate_authority_certificates" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "certificate_authority_certificates" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "certificate_authority_certificates" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "certificate_authority_link_certificates" table
CREATE TABLE "certificate_authority_link_certificates" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "certificate_id" uuid NOT NULL,
  "certificate_authority_id" uuid NOT NULL,
  "generation" bigint NOT NULL,
  "key_id" uuid NOT NULL,
  "alternative_key_id" uuid NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("tenant_id", "certificate_id"),
  CONSTRAINT "certificate_authority_link_ce_tenant_id_certificate_authori_key" UNIQUE ("tenant_id", "certificate_authority_id", "generation"),
  CONSTRAINT "certificate_authority_link_ce_tenant_id_alternative_key_id_fkey" FOREIGN KEY ("tenant_id", "alternative_key_id") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "certificate_authority_link_ce_tenant_id_certificate_author_fkey" FOREIGN KEY ("tenant_id", "certificate_authority_id") REFERENCES "certificate_authorities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "certificate_authority_link_certif_tenant_id_certificate_id_fkey" FOREIGN KEY ("tenant_id", "certificate_id") REFERENCES "certificates" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "certificate_authority_link_certificates_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_authority_link_certificates_tenant_id_key_id_fkey" FOREIGN KEY ("tenant_id", "key_id") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT
);
-- Create index "certificate_authority_link_ce_tenant_id_certificate_authori_idx" to table: "certificate_authority_link_certificates"
CREATE INDEX "certificate_authority_link_ce_tenant_id_certificate_authori_idx" ON "certificate_authority_link_certificates" ("tenant_id", "certificate_authority_id");
-- Enable and enforce row-level security for "certificate_authority_link_certificates" table
ALTER TABLE "certificate_authority_link_certificates" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "certificate_authority_link_certificates" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "certificate_authority_link_certificates" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "publishers" table
CREATE TABLE "publishers" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "name" text NOT NULL,
  "description" text NOT NULL,
  "publisher_type" text NOT NULL,
  "config_data" bytea NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "publishers_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "publishers_tenant_id_name_key" UNIQUE ("tenant_id", "name"),
  CONSTRAINT "publishers_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "publishers_name_check" CHECK (length(TRIM(BOTH FROM name)) > 0),
  CONSTRAINT "publishers_publisher_type_check" CHECK (publisher_type ~ '^[a-z][a-z0-9._-]*$'::text)
);
-- Create index "publishers_tenant_id_publisher_type_idx" to table: "publishers"
CREATE INDEX "publishers_tenant_id_publisher_type_idx" ON "publishers" ("tenant_id", "publisher_type");
-- Enable and enforce row-level security for "publishers" table
ALTER TABLE "publishers" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "certificate_authority_publishers" table
CREATE TABLE "certificate_authority_publishers" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "certificate_authority_id" uuid NOT NULL,
  "publisher_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "certificate_authority_id", "publisher_id"),
  CONSTRAINT "certificate_authority_publish_tenant_id_certificate_author_fkey" FOREIGN KEY ("tenant_id", "certificate_authority_id") REFERENCES "certificate_authorities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "certificate_authority_publishers_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_authority_publishers_tenant_id_publisher_id_fkey" FOREIGN KEY ("tenant_id", "publisher_id") REFERENCES "publishers" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "certificate_authority_publishers_tenant_id_publisher_id_idx" to table: "certificate_authority_publishers"
CREATE INDEX "certificate_authority_publishers_tenant_id_publisher_id_idx" ON "certificate_authority_publishers" ("tenant_id", "publisher_id");
-- Enable and enforce row-level security for "certificate_authority_publishers" table
ALTER TABLE "certificate_authority_publishers" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "certificate_authority_publishers" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "certificate_authority_publishers" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "certificate_ids" table
CREATE TABLE "certificate_ids" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "certificate_id" uuid NOT NULL,
  "hash_algorithm" integer NOT NULL,
  "issuer_name_hash" bytea NOT NULL,
  "issuer_key_hash" bytea NOT NULL,
  "serial_number" numeric NOT NULL,
  CONSTRAINT "certificate_ids_tenant_id_certificate_id_fkey" FOREIGN KEY ("tenant_id", "certificate_id") REFERENCES "certificates" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "certificate_ids_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_ids_serial_number_check" CHECK (serial_number >= (0)::numeric)
);
-- Create index "certificate_ids_tenant_id_certificate_id_idx" to table: "certificate_ids"
CREATE INDEX "certificate_ids_tenant_id_certificate_id_idx" ON "certificate_ids" ("tenant_id", "certificate_id");
-- Create index "certificate_ids_tenant_id_hash_algorithm_issuer_name_hash_i_idx" to table: "certificate_ids"
CREATE UNIQUE INDEX "certificate_ids_tenant_id_hash_algorithm_issuer_name_hash_i_idx" ON "certificate_ids" ("tenant_id", "hash_algorithm", "issuer_name_hash", "issuer_key_hash", "serial_number");
-- Enable and enforce row-level security for "certificate_ids" table
ALTER TABLE "certificate_ids" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "certificate_ids" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "certificate_ids" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "certificate_issuers" table
CREATE TABLE "certificate_issuers" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "certificate_id" uuid NOT NULL,
  "issuer_certificate_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "certificate_id"),
  CONSTRAINT "certificate_issuers_tenant_id_certificate_id_fkey" FOREIGN KEY ("tenant_id", "certificate_id") REFERENCES "certificates" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "certificate_issuers_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_issuers_tenant_id_issuer_certificate_id_fkey" FOREIGN KEY ("tenant_id", "issuer_certificate_id") REFERENCES "certificates" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION DEFERRABLE,
  CONSTRAINT "certificate_issuers_check" CHECK (certificate_id <> issuer_certificate_id)
);
-- Create index "certificate_issuers_tenant_id_issuer_certificate_id_idx" to table: "certificate_issuers"
CREATE INDEX "certificate_issuers_tenant_id_issuer_certificate_id_idx" ON "certificate_issuers" ("tenant_id", "issuer_certificate_id");
-- Enable and enforce row-level security for "certificate_issuers" table
ALTER TABLE "certificate_issuers" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "certificate_issuers" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "certificate_issuers" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "certificate_profile_certificate_authorities" table
CREATE TABLE "certificate_profile_certificate_authorities" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "certificate_profile_id" uuid NOT NULL,
  "certificate_authority_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "certificate_profile_id", "certificate_authority_id"),
  CONSTRAINT "certificate_profile_certifica_tenant_id_certificate_author_fkey" FOREIGN KEY ("tenant_id", "certificate_authority_id") REFERENCES "certificate_authorities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE DEFERRABLE,
  CONSTRAINT "certificate_profile_certifica_tenant_id_certificate_profil_fkey" FOREIGN KEY ("tenant_id", "certificate_profile_id") REFERENCES "certificate_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE DEFERRABLE,
  CONSTRAINT "certificate_profile_certificate_authorities_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION
);
-- Create index "certificate_profile_certifica_tenant_id_certificate_authori_idx" to table: "certificate_profile_certificate_authorities"
CREATE INDEX "certificate_profile_certifica_tenant_id_certificate_authori_idx" ON "certificate_profile_certificate_authorities" ("tenant_id", "certificate_authority_id");
-- Enable and enforce row-level security for "certificate_profile_certificate_authorities" table
ALTER TABLE "certificate_profile_certificate_authorities" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "certificate_profile_certificate_authorities" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "certificate_profile_certificate_authorities" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "certificate_profile_publishers" table
CREATE TABLE "certificate_profile_publishers" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "certificate_profile_id" uuid NOT NULL,
  "publisher_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "certificate_profile_id", "publisher_id"),
  CONSTRAINT "certificate_profile_publisher_tenant_id_certificate_profil_fkey" FOREIGN KEY ("tenant_id", "certificate_profile_id") REFERENCES "certificate_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "certificate_profile_publishers_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "certificate_profile_publishers_tenant_id_publisher_id_fkey" FOREIGN KEY ("tenant_id", "publisher_id") REFERENCES "publishers" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "certificate_profile_publishers_tenant_id_publisher_id_idx" to table: "certificate_profile_publishers"
CREATE INDEX "certificate_profile_publishers_tenant_id_publisher_id_idx" ON "certificate_profile_publishers" ("tenant_id", "publisher_id");
-- Enable and enforce row-level security for "certificate_profile_publishers" table
ALTER TABLE "certificate_profile_publishers" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "certificate_profile_publishers" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "certificate_profile_publishers" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "certificate_profiles" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "certificate_profiles" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "certificates" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "certificates" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "client_cert_issuers" table
CREATE TABLE "client_cert_issuers" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "name" text NOT NULL,
  "key_id" uuid NOT NULL,
  "certificate" bytea NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "client_cert_issuers_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "client_cert_issuers_tenant_id_name_key" UNIQUE ("tenant_id", "name"),
  CONSTRAINT "client_cert_issuers_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "client_cert_issuers_tenant_id_key_id_fkey" FOREIGN KEY ("tenant_id", "key_id") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "client_cert_issuers_name_check" CHECK (length(TRIM(BOTH FROM name)) > 0)
);
-- Create index "client_cert_issuers_tenant_id_key_id_idx" to table: "client_cert_issuers"
CREATE INDEX "client_cert_issuers_tenant_id_key_id_idx" ON "client_cert_issuers" ("tenant_id", "key_id");
-- Enable and enforce row-level security for "client_cert_issuers" table
ALTER TABLE "client_cert_issuers" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "client_cert_issuers" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "client_cert_issuers" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "custom_certificate_extensions" table
CREATE TABLE "custom_certificate_extensions" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "oid" text NOT NULL,
  "name" text NOT NULL,
  "description" text NOT NULL,
  "critical" boolean NOT NULL,
  "required" boolean NOT NULL,
  "dynamic" boolean NOT NULL,
  "value_encoding" integer NOT NULL,
  "value" bytea NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "custom_certificate_extensions_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "custom_certificate_extensions_tenant_id_name_key" UNIQUE ("tenant_id", "name"),
  CONSTRAINT "custom_certificate_extensions_tenant_id_oid_key" UNIQUE ("tenant_id", "oid"),
  CONSTRAINT "custom_certificate_extensions_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "custom_certificate_extensions_name_check" CHECK (length(TRIM(BOTH FROM name)) > 0),
  CONSTRAINT "custom_certificate_extensions_oid_check" CHECK (length(TRIM(BOTH FROM oid)) > 0)
);
-- Enable and enforce row-level security for "custom_certificate_extensions" table
ALTER TABLE "custom_certificate_extensions" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "custom_certificate_extensions" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "custom_certificate_extensions" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "custom_extended_key_usages" table
CREATE TABLE "custom_extended_key_usages" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "oid" text NOT NULL,
  "name" text NOT NULL,
  "description" text NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "custom_extended_key_usages_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "custom_extended_key_usages_tenant_id_name_key" UNIQUE ("tenant_id", "name"),
  CONSTRAINT "custom_extended_key_usages_tenant_id_oid_key" UNIQUE ("tenant_id", "oid"),
  CONSTRAINT "custom_extended_key_usages_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "custom_extended_key_usages_name_check" CHECK (length(TRIM(BOTH FROM name)) > 0),
  CONSTRAINT "custom_extended_key_usages_oid_check" CHECK (length(TRIM(BOTH FROM oid)) > 0)
);
-- Enable and enforce row-level security for "custom_extended_key_usages" table
ALTER TABLE "custom_extended_key_usages" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "custom_extended_key_usages" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "custom_extended_key_usages" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "end_entity_profiles" table
CREATE TABLE "end_entity_profiles" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "name" text NOT NULL,
  "description" text NOT NULL,
  "login_id_prefix" text NOT NULL,
  "login_id_suffix" text NOT NULL,
  "login_id_auto_generated" boolean NOT NULL,
  "login_id_validation" boolean NOT NULL,
  "login_id_regex" text NOT NULL,
  "default_password" text NOT NULL,
  "password_required" boolean NOT NULL,
  "password_auto_generated" boolean NOT NULL,
  "password_generation_charset" integer NOT NULL,
  "password_generation_length" bigint NOT NULL,
  "minimum_password_strength" bigint NOT NULL,
  "store_cleartext_password" boolean NOT NULL,
  "password_expiration" interval NOT NULL DEFAULT '00:00:00'::interval,
  "use_email" boolean NOT NULL,
  "email_required" boolean NOT NULL,
  "email_domain_modifiable" boolean NOT NULL,
  "email_domain" text NOT NULL,
  "use_key_recoverable" boolean NOT NULL DEFAULT false,
  "key_recoverable" boolean NOT NULL DEFAULT false,
  "key_recoverable_required" boolean NOT NULL DEFAULT false,
  "default_certificate_profile_id" uuid NULL,
  "default_certificate_authority_id" uuid NULL,
  "use_validity_start_time" boolean NOT NULL,
  "validity_start_time_modifiable" boolean NOT NULL,
  "validity_start_time_offset" interval NOT NULL,
  "validity_start_date" timestamptz NOT NULL,
  "use_validity_end_time" boolean NOT NULL,
  "validity_end_time_modifiable" boolean NOT NULL,
  "validity_end_time_offset" interval NOT NULL,
  "validity_end_date" timestamptz NOT NULL,
  "allowed_requests" bigint NOT NULL DEFAULT 1,
  "allow_renewal_before_expiration_days" bigint NOT NULL,
  "provider_id" text NOT NULL,
  "provider_config" bytea NOT NULL,
  PRIMARY KEY ("tenant_id", "id"),
  CONSTRAINT "end_entity_profiles_tenant_id_name_key" UNIQUE ("tenant_id", "name"),
  CONSTRAINT "end_entity_profiles_tenant_id_default_certificate_authorit_fkey" FOREIGN KEY ("tenant_id", "default_certificate_authority_id") REFERENCES "certificate_authorities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "end_entity_profiles_tenant_id_default_certificate_profile__fkey" FOREIGN KEY ("tenant_id", "default_certificate_profile_id") REFERENCES "certificate_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "end_entity_profiles_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "end_entity_profiles_allow_renewal_before_expiration_days_check" CHECK (allow_renewal_before_expiration_days >= 0),
  CONSTRAINT "end_entity_profiles_allowed_requests_check" CHECK (allowed_requests >= 0),
  CONSTRAINT "end_entity_profiles_name_check" CHECK ((length(TRIM(BOTH FROM name)) >= 3) AND (length(TRIM(BOTH FROM name)) <= 64)),
  CONSTRAINT "end_entity_profiles_password_expiration_check" CHECK (password_expiration >= '00:00:00'::interval),
  CONSTRAINT "end_entity_profiles_password_generation_length_check" CHECK ((password_generation_length = 0) OR (password_generation_length >= 4)),
  CONSTRAINT "end_entity_profiles_provider_id_check" CHECK (provider_id ~ '^[a-z][a-z0-9._-]*$'::text)
);
-- Create index "end_entity_profiles_tenant_id_provider_id_idx" to table: "end_entity_profiles"
CREATE INDEX "end_entity_profiles_tenant_id_provider_id_idx" ON "end_entity_profiles" ("tenant_id", "provider_id");
-- Enable and enforce row-level security for "end_entity_profiles" table
ALTER TABLE "end_entity_profiles" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "end_entities" table
CREATE TABLE "end_entities" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "login_id" text NOT NULL,
  "display_name" text NOT NULL,
  "status" integer NOT NULL,
  "email" text NOT NULL,
  "password" text NOT NULL,
  "password_clear" bytea NULL,
  "description" text NOT NULL,
  "key_recoverable" boolean NOT NULL DEFAULT false,
  "end_entity_profile_id" uuid NOT NULL,
  "certificate_profile_id" uuid NOT NULL,
  "certificate_authority_id" uuid NOT NULL,
  "validity_start_time_offset" interval NOT NULL,
  "validity_start_date" timestamptz NULL,
  "validity_end_time_offset" interval NOT NULL,
  "validity_end_date" timestamptz NULL,
  "remaining_requests" bigint NOT NULL DEFAULT 1,
  "provider_id" text NOT NULL,
  "provider_config" bytea NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "end_entities_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "end_entities_tenant_id_login_id_key" UNIQUE ("tenant_id", "login_id"),
  CONSTRAINT "end_entities_tenant_id_certificate_authority_id_fkey" FOREIGN KEY ("tenant_id", "certificate_authority_id") REFERENCES "certificate_authorities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "end_entities_tenant_id_certificate_profile_id_fkey" FOREIGN KEY ("tenant_id", "certificate_profile_id") REFERENCES "certificate_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "end_entities_tenant_id_end_entity_profile_id_fkey" FOREIGN KEY ("tenant_id", "end_entity_profile_id") REFERENCES "end_entity_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "end_entities_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "end_entities_check" CHECK ((validity_start_date IS NULL) OR (validity_end_date IS NULL) OR (validity_start_date < validity_end_date)),
  CONSTRAINT "end_entities_login_id_check" CHECK ((length(TRIM(BOTH FROM login_id)) >= 3) AND (length(TRIM(BOTH FROM login_id)) <= 64)),
  CONSTRAINT "end_entities_provider_id_check" CHECK (provider_id ~ '^[a-z][a-z0-9._-]*$'::text),
  CONSTRAINT "end_entities_remaining_requests_check" CHECK (remaining_requests >= 0),
  CONSTRAINT "end_entities_status_check" CHECK (status >= 0)
);
-- Create index "end_entities_tenant_id_certificate_authority_id_idx" to table: "end_entities"
CREATE INDEX "end_entities_tenant_id_certificate_authority_id_idx" ON "end_entities" ("tenant_id", "certificate_authority_id");
-- Create index "end_entities_tenant_id_certificate_profile_id_idx" to table: "end_entities"
CREATE INDEX "end_entities_tenant_id_certificate_profile_id_idx" ON "end_entities" ("tenant_id", "certificate_profile_id");
-- Create index "end_entities_tenant_id_end_entity_profile_id_status_updated_idx" to table: "end_entities"
CREATE INDEX "end_entities_tenant_id_end_entity_profile_id_status_updated_idx" ON "end_entities" ("tenant_id", "end_entity_profile_id", "status", "updated_at");
-- Create index "end_entities_tenant_id_provider_id_idx" to table: "end_entities"
CREATE INDEX "end_entities_tenant_id_provider_id_idx" ON "end_entities" ("tenant_id", "provider_id");
-- Create index "end_entities_tenant_id_remaining_requests_idx" to table: "end_entities"
CREATE INDEX "end_entities_tenant_id_remaining_requests_idx" ON "end_entities" ("tenant_id", "remaining_requests");
-- Create index "end_entities_tenant_id_status_idx" to table: "end_entities"
CREATE INDEX "end_entities_tenant_id_status_idx" ON "end_entities" ("tenant_id", "status");
-- Create index "end_entities_tenant_id_updated_at_id_idx" to table: "end_entities"
CREATE INDEX "end_entities_tenant_id_updated_at_id_idx" ON "end_entities" ("tenant_id", "updated_at", "id");
-- Enable and enforce row-level security for "end_entities" table
ALTER TABLE "end_entities" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "end_entities" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "end_entities" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "end_entity_key_recovery_data" table
CREATE TABLE "end_entity_key_recovery_data" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "end_entity_id" uuid NOT NULL,
  "certificate_id" uuid NULL,
  "key_type" integer NOT NULL,
  "key_data" bytea NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "end_entity_key_recovery_data_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "end_entity_key_recovery_data_tenant_id_certificate_id_fkey" FOREIGN KEY ("tenant_id", "certificate_id") REFERENCES "certificates" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "end_entity_key_recovery_data_tenant_id_end_entity_id_fkey" FOREIGN KEY ("tenant_id", "end_entity_id") REFERENCES "end_entities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "end_entity_key_recovery_data_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "end_entity_key_recovery_data_key_type_check" CHECK (key_type >= 0)
);
-- Create index "end_entity_key_recovery_data_tenant_id_certificate_id_idx" to table: "end_entity_key_recovery_data"
CREATE INDEX "end_entity_key_recovery_data_tenant_id_certificate_id_idx" ON "end_entity_key_recovery_data" ("tenant_id", "certificate_id");
-- Create index "end_entity_key_recovery_data_tenant_id_end_entity_id_idx" to table: "end_entity_key_recovery_data"
CREATE INDEX "end_entity_key_recovery_data_tenant_id_end_entity_id_idx" ON "end_entity_key_recovery_data" ("tenant_id", "end_entity_id");
-- Enable and enforce row-level security for "end_entity_key_recovery_data" table
ALTER TABLE "end_entity_key_recovery_data" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "end_entity_key_recovery_data" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "end_entity_key_recovery_data" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "end_entity_profile_certificate_authorities" table
CREATE TABLE "end_entity_profile_certificate_authorities" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "end_entity_profile_id" uuid NOT NULL,
  "certificate_authority_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "end_entity_profile_id", "certificate_authority_id"),
  CONSTRAINT "end_entity_profile_certifica_tenant_id_end_entity_profile_fkey1" FOREIGN KEY ("tenant_id", "end_entity_profile_id") REFERENCES "end_entity_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "end_entity_profile_certificat_tenant_id_certificate_author_fkey" FOREIGN KEY ("tenant_id", "certificate_authority_id") REFERENCES "certificate_authorities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "end_entity_profile_certificate_authorities_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION
);
-- Create index "end_entity_profile_certificat_tenant_id_certificate_authori_idx" to table: "end_entity_profile_certificate_authorities"
CREATE INDEX "end_entity_profile_certificat_tenant_id_certificate_authori_idx" ON "end_entity_profile_certificate_authorities" ("tenant_id", "certificate_authority_id");
-- Enable and enforce row-level security for "end_entity_profile_certificate_authorities" table
ALTER TABLE "end_entity_profile_certificate_authorities" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "end_entity_profile_certificate_authorities" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "end_entity_profile_certificate_authorities" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "end_entity_profile_certificate_profiles" table
CREATE TABLE "end_entity_profile_certificate_profiles" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "end_entity_profile_id" uuid NOT NULL,
  "certificate_profile_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "end_entity_profile_id", "certificate_profile_id"),
  CONSTRAINT "end_entity_profile_certificat_tenant_id_certificate_profil_fkey" FOREIGN KEY ("tenant_id", "certificate_profile_id") REFERENCES "certificate_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "end_entity_profile_certificat_tenant_id_end_entity_profile_fkey" FOREIGN KEY ("tenant_id", "end_entity_profile_id") REFERENCES "end_entity_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "end_entity_profile_certificate_profiles_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION
);
-- Create index "end_entity_profile_certificat_tenant_id_certificate_profile_idx" to table: "end_entity_profile_certificate_profiles"
CREATE INDEX "end_entity_profile_certificat_tenant_id_certificate_profile_idx" ON "end_entity_profile_certificate_profiles" ("tenant_id", "certificate_profile_id");
-- Enable and enforce row-level security for "end_entity_profile_certificate_profiles" table
ALTER TABLE "end_entity_profile_certificate_profiles" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "end_entity_profile_certificate_profiles" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "end_entity_profile_certificate_profiles" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "end_entity_profile_publishers" table
CREATE TABLE "end_entity_profile_publishers" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "end_entity_profile_id" uuid NOT NULL,
  "publisher_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "end_entity_profile_id", "publisher_id"),
  CONSTRAINT "end_entity_profile_publishers_tenant_id_end_entity_profile_fkey" FOREIGN KEY ("tenant_id", "end_entity_profile_id") REFERENCES "end_entity_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "end_entity_profile_publishers_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "end_entity_profile_publishers_tenant_id_publisher_id_fkey" FOREIGN KEY ("tenant_id", "publisher_id") REFERENCES "publishers" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "end_entity_profile_publishers_tenant_id_publisher_id_idx" to table: "end_entity_profile_publishers"
CREATE INDEX "end_entity_profile_publishers_tenant_id_publisher_id_idx" ON "end_entity_profile_publishers" ("tenant_id", "publisher_id");
-- Enable and enforce row-level security for "end_entity_profile_publishers" table
ALTER TABLE "end_entity_profile_publishers" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "end_entity_profile_publishers" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "end_entity_profile_publishers" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "end_entity_profiles" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "end_entity_profiles" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "end_entity_publishers" table
CREATE TABLE "end_entity_publishers" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "end_entity_id" uuid NOT NULL,
  "publisher_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "end_entity_id", "publisher_id"),
  CONSTRAINT "end_entity_publishers_tenant_id_end_entity_id_fkey" FOREIGN KEY ("tenant_id", "end_entity_id") REFERENCES "end_entities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "end_entity_publishers_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "end_entity_publishers_tenant_id_publisher_id_fkey" FOREIGN KEY ("tenant_id", "publisher_id") REFERENCES "publishers" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "end_entity_publishers_tenant_id_publisher_id_idx" to table: "end_entity_publishers"
CREATE INDEX "end_entity_publishers_tenant_id_publisher_id_idx" ON "end_entity_publishers" ("tenant_id", "publisher_id");
-- Enable and enforce row-level security for "end_entity_publishers" table
ALTER TABLE "end_entity_publishers" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "end_entity_publishers" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "end_entity_publishers" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "work_items" table
CREATE TABLE "work_items" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "approval_profile_id" uuid NOT NULL,
  "resource_type" integer NOT NULL,
  "resource_id" uuid NOT NULL,
  "pending_data" bytea NOT NULL DEFAULT '\x',
  "description" text NOT NULL,
  "status" integer NOT NULL DEFAULT 1,
  "status_reason" text NOT NULL DEFAULT '',
  PRIMARY KEY ("id"),
  CONSTRAINT "work_items_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "work_items_tenant_id_approval_profile_id_fkey" FOREIGN KEY ("tenant_id", "approval_profile_id") REFERENCES "approval_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "work_items_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION
);
-- Create index "work_items_tenant_id_resource_type_resource_id_status_idx" to table: "work_items"
CREATE INDEX "work_items_tenant_id_resource_type_resource_id_status_idx" ON "work_items" ("tenant_id", "resource_type", "resource_id", "status");
-- Create index "work_items_tenant_id_status_idx" to table: "work_items"
CREATE INDEX "work_items_tenant_id_status_idx" ON "work_items" ("tenant_id", "status");
-- Enable and enforce row-level security for "work_items" table
ALTER TABLE "work_items" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "enrollment_requests" table
CREATE TABLE "enrollment_requests" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "end_entity_id" uuid NOT NULL,
  "status" bigint NOT NULL,
  "certificate_id" uuid NULL,
  "work_item_id" uuid NULL,
  "request_format" text NOT NULL,
  "request_data" bytea NOT NULL,
  "protocol" bigint NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "enrollment_requests_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "enrollment_requests_tenant_id_certificate_id_fkey" FOREIGN KEY ("tenant_id", "certificate_id") REFERENCES "certificates" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "enrollment_requests_tenant_id_end_entity_id_fkey" FOREIGN KEY ("tenant_id", "end_entity_id") REFERENCES "end_entities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "enrollment_requests_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "enrollment_requests_tenant_id_work_item_id_fkey" FOREIGN KEY ("tenant_id", "work_item_id") REFERENCES "work_items" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "enrollment_requests_status_check" CHECK (status >= 0)
);
-- Create index "enrollment_requests_tenant_id_certificate_id_idx" to table: "enrollment_requests"
CREATE INDEX "enrollment_requests_tenant_id_certificate_id_idx" ON "enrollment_requests" ("tenant_id", "certificate_id");
-- Create index "enrollment_requests_tenant_id_end_entity_id_idx" to table: "enrollment_requests"
CREATE INDEX "enrollment_requests_tenant_id_end_entity_id_idx" ON "enrollment_requests" ("tenant_id", "end_entity_id");
-- Create index "enrollment_requests_tenant_id_work_item_id_idx" to table: "enrollment_requests"
CREATE UNIQUE INDEX "enrollment_requests_tenant_id_work_item_id_idx" ON "enrollment_requests" ("tenant_id", "work_item_id") WHERE (work_item_id IS NOT NULL);
-- Enable and enforce row-level security for "enrollment_requests" table
ALTER TABLE "enrollment_requests" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "enrollment_requests" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "enrollment_requests" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "envcrypto_config" table
CREATE TABLE "envcrypto_config" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" bigint NOT NULL,
  "wrapped_dek" bytea NOT NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("tenant_id", "id"),
  CONSTRAINT "envcrypto_config_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "envcrypto_config_id_check" CHECK (id = 1)
);
-- Enable and enforce row-level security for "envcrypto_config" table
ALTER TABLE "envcrypto_config" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "envcrypto_config" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "envcrypto_config" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "groups" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "groups" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "issued_certificates" table
CREATE TABLE "issued_certificates" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "certificate_id" uuid NOT NULL,
  "issued_from_certificate_profile_id" uuid NOT NULL,
  "end_entity_id" uuid NULL,
  "issued_by_certificate_authority_id" uuid NOT NULL,
  "issued_by_key_id" uuid NOT NULL,
  "issued_by_alternative_key_id" uuid NULL,
  "protocol_used" integer NOT NULL,
  "partition_identifier" text NOT NULL,
  "status_updated_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("tenant_id", "certificate_id"),
  CONSTRAINT "issued_certificates_tenant_id_certificate_id_fkey" FOREIGN KEY ("tenant_id", "certificate_id") REFERENCES "certificates" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "issued_certificates_tenant_id_end_entity_id_fkey" FOREIGN KEY ("tenant_id", "end_entity_id") REFERENCES "end_entities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "issued_certificates_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "issued_certificates_tenant_id_issued_by_alternative_key_id_fkey" FOREIGN KEY ("tenant_id", "issued_by_alternative_key_id") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "issued_certificates_tenant_id_issued_by_certificate_author_fkey" FOREIGN KEY ("tenant_id", "issued_by_certificate_authority_id") REFERENCES "certificate_authorities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "issued_certificates_tenant_id_issued_by_key_id_fkey" FOREIGN KEY ("tenant_id", "issued_by_key_id") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT,
  CONSTRAINT "issued_certificates_tenant_id_issued_from_certificate_prof_fkey" FOREIGN KEY ("tenant_id", "issued_from_certificate_profile_id") REFERENCES "certificate_profiles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE RESTRICT
);
-- Create index "issued_certificates_tenant_id_issued_by_certificate_author_idx1" to table: "issued_certificates"
CREATE INDEX "issued_certificates_tenant_id_issued_by_certificate_author_idx1" ON "issued_certificates" ("tenant_id", "issued_by_certificate_authority_id", "issued_by_key_id");
-- Create index "issued_certificates_tenant_id_issued_by_certificate_authori_idx" to table: "issued_certificates"
CREATE INDEX "issued_certificates_tenant_id_issued_by_certificate_authori_idx" ON "issued_certificates" ("tenant_id", "issued_by_certificate_authority_id");
-- Create index "issued_certificates_tenant_id_issued_from_certificate_profi_idx" to table: "issued_certificates"
CREATE INDEX "issued_certificates_tenant_id_issued_from_certificate_profi_idx" ON "issued_certificates" ("tenant_id", "issued_from_certificate_profile_id");
-- Create index "issued_certificates_tenant_id_status_updated_at_certificate_idx" to table: "issued_certificates"
CREATE INDEX "issued_certificates_tenant_id_status_updated_at_certificate_idx" ON "issued_certificates" ("tenant_id", "status_updated_at", "certificate_id");
-- Enable and enforce row-level security for "issued_certificates" table
ALTER TABLE "issued_certificates" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "issued_certificates" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "issued_certificates" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "key_storage_config_crypto_keys" table
CREATE TABLE "key_storage_config_crypto_keys" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "key_storage_config_id" uuid NOT NULL,
  "crypto_key_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "key_storage_config_id"),
  CONSTRAINT "key_storage_config_crypto_key_tenant_id_key_storage_config_fkey" FOREIGN KEY ("tenant_id", "key_storage_config_id") REFERENCES "key_storage_configs" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "key_storage_config_crypto_keys_tenant_id_crypto_key_id_fkey" FOREIGN KEY ("tenant_id", "crypto_key_id") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION DEFERRABLE,
  CONSTRAINT "key_storage_config_crypto_keys_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION
);
-- Create index "key_storage_config_crypto_keys_tenant_id_crypto_key_id_idx" to table: "key_storage_config_crypto_keys"
CREATE INDEX "key_storage_config_crypto_keys_tenant_id_crypto_key_id_idx" ON "key_storage_config_crypto_keys" ("tenant_id", "crypto_key_id");
-- Enable and enforce row-level security for "key_storage_config_crypto_keys" table
ALTER TABLE "key_storage_config_crypto_keys" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "key_storage_config_crypto_keys" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "key_storage_config_crypto_keys" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "key_storage_configs" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "key_storage_configs" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "keys" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "keys" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "protocol_configs" table
CREATE TABLE "protocol_configs" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "name" text NOT NULL,
  "description" text NOT NULL,
  "protocol_type" text NOT NULL,
  "config_data" bytea NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "protocol_configs_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "protocol_configs_tenant_id_protocol_type_name_key" UNIQUE ("tenant_id", "protocol_type", "name"),
  CONSTRAINT "protocol_configs_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "protocol_configs_name_check" CHECK (length(TRIM(BOTH FROM name)) > 0),
  CONSTRAINT "protocol_configs_protocol_type_check" CHECK (protocol_type ~ '^[a-z][a-z0-9._-]*$'::text)
);
-- Enable and enforce row-level security for "protocol_configs" table
ALTER TABLE "protocol_configs" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "msae_certificate_templates" table
CREATE TABLE "msae_certificate_templates" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "protocol_config_id" uuid NULL,
  "name" text NOT NULL,
  "display_name" text NOT NULL,
  "common_name" text NOT NULL,
  "distinguished_name" text NOT NULL,
  "when_created" timestamptz NOT NULL,
  "when_changed" timestamptz NOT NULL,
  "oid" jsonb NOT NULL,
  "version" text NOT NULL,
  "schema_version" integer NOT NULL,
  "certificate_application_policies" jsonb NOT NULL,
  "ra_application_policies" jsonb NOT NULL,
  "critical_extensions" jsonb NOT NULL,
  "extended_key_usage" jsonb NOT NULL,
  "validity_period" interval NOT NULL,
  "renewal_period" interval NOT NULL,
  "key_usage" integer NOT NULL,
  "default_key_spec" integer NOT NULL,
  "certificate_template_flags" integer[] NOT NULL,
  "certificate_template_name_flags" integer[] NOT NULL,
  "certificate_template_enrollment_flags" integer[] NOT NULL,
  "private_key_flags" integer[] NOT NULL,
  "minimum_key_size" bigint NOT NULL,
  "default_csps" text[] NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "msae_certificate_templates_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "msae_certificate_templates_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "msae_certificate_templates_tenant_id_protocol_config_id_fkey" FOREIGN KEY ("tenant_id", "protocol_config_id") REFERENCES "protocol_configs" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "msae_certificate_templates_tenant_id_name_protocol_config_i_idx" to table: "msae_certificate_templates"
CREATE UNIQUE INDEX "msae_certificate_templates_tenant_id_name_protocol_config_i_idx" ON "msae_certificate_templates" ("tenant_id", "name", "protocol_config_id");
-- Create index "msae_certificate_templates_tenant_id_protocol_config_id_idx" to table: "msae_certificate_templates"
CREATE INDEX "msae_certificate_templates_tenant_id_protocol_config_id_idx" ON "msae_certificate_templates" ("tenant_id", "protocol_config_id");
-- Enable and enforce row-level security for "msae_certificate_templates" table
ALTER TABLE "msae_certificate_templates" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "msae_certificate_templates" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "msae_certificate_templates" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "msae_template_mappings" table
CREATE TABLE "msae_template_mappings" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "msae_protocol_config_id" uuid NOT NULL,
  "certificate_template_id" uuid NOT NULL,
  "certificate_profile_id" uuid NOT NULL,
  "end_entity_profile_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "msae_protocol_config_id", "certificate_template_id"),
  CONSTRAINT "msae_template_mappings_tenant_id_certificate_template_id_fkey" FOREIGN KEY ("tenant_id", "certificate_template_id") REFERENCES "msae_certificate_templates" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "msae_template_mappings_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "msae_template_mappings_tenant_id_msae_protocol_config_id_fkey" FOREIGN KEY ("tenant_id", "msae_protocol_config_id") REFERENCES "protocol_configs" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Enable and enforce row-level security for "msae_template_mappings" table
ALTER TABLE "msae_template_mappings" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "msae_template_mappings" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "msae_template_mappings" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "ocsp_preproduction_work" table
CREATE TABLE "ocsp_preproduction_work" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "protocol_name" text NOT NULL,
  "certificate_id" uuid NOT NULL,
  "status_updated_at" timestamptz NOT NULL,
  "priority" smallint NOT NULL,
  "due_at" timestamptz NOT NULL,
  "lease_token" text NULL,
  "lease_until" timestamptz NULL,
  "attempts" integer NOT NULL DEFAULT 0,
  "last_error" text NULL,
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("tenant_id", "protocol_name", "certificate_id"),
  CONSTRAINT "ocsp_preproduction_work_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION
);
-- Create index "ocsp_preproduction_work_tenant_id_lease_until_idx" to table: "ocsp_preproduction_work"
CREATE INDEX "ocsp_preproduction_work_tenant_id_lease_until_idx" ON "ocsp_preproduction_work" ("tenant_id", "lease_until") WHERE (lease_until IS NOT NULL);
-- Create index "ocsp_preproduction_work_tenant_id_protocol_name_priority_du_idx" to table: "ocsp_preproduction_work"
CREATE INDEX "ocsp_preproduction_work_tenant_id_protocol_name_priority_du_idx" ON "ocsp_preproduction_work" ("tenant_id", "protocol_name", "priority" DESC, "due_at", "certificate_id");
-- Enable and enforce row-level security for "ocsp_preproduction_work" table
ALTER TABLE "ocsp_preproduction_work" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "ocsp_preproduction_work" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "ocsp_preproduction_work" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "ocsp_responder_bindings" table
CREATE TABLE "ocsp_responder_bindings" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "protocol_name" text NOT NULL,
  "issuing_certificate_authority_id" uuid NOT NULL,
  "issuer_certificate_id" uuid NOT NULL,
  "responder_key_id" uuid NOT NULL,
  "responder_certificate_der" bytea NOT NULL,
  "responder_certificate_chain_der" bytea[] NOT NULL DEFAULT '{}',
  "not_before" timestamptz NOT NULL,
  "not_after" timestamptz NOT NULL,
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("tenant_id", "protocol_name", "issuer_certificate_id"),
  CONSTRAINT "ocsp_responder_bindings_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "ocsp_responder_bindings_tenant_id_issuer_certificate_id_fkey" FOREIGN KEY ("tenant_id", "issuer_certificate_id") REFERENCES "certificates" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "ocsp_responder_bindings_tenant_id_issuing_certificate_auth_fkey" FOREIGN KEY ("tenant_id", "issuing_certificate_authority_id") REFERENCES "certificate_authorities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "ocsp_responder_bindings_tenant_id_responder_key_id_fkey" FOREIGN KEY ("tenant_id", "responder_key_id") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "ocsp_responder_bindings_tenant_id_not_after_idx" to table: "ocsp_responder_bindings"
CREATE INDEX "ocsp_responder_bindings_tenant_id_not_after_idx" ON "ocsp_responder_bindings" ("tenant_id", "not_after");
-- Create index "ocsp_responder_bindings_tenant_id_responder_key_id_issuer_c_idx" to table: "ocsp_responder_bindings"
CREATE INDEX "ocsp_responder_bindings_tenant_id_responder_key_id_issuer_c_idx" ON "ocsp_responder_bindings" ("tenant_id", "responder_key_id", "issuer_certificate_id");
-- Enable and enforce row-level security for "ocsp_responder_bindings" table
ALTER TABLE "ocsp_responder_bindings" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "ocsp_responder_bindings" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "ocsp_responder_bindings" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "ocsp_status_harvest_cursor" table
CREATE TABLE "ocsp_status_harvest_cursor" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "name" text NOT NULL,
  "after_updated_at" timestamptz NOT NULL,
  "after_certificate_id" uuid NOT NULL,
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("tenant_id", "name"),
  CONSTRAINT "ocsp_status_harvest_cursor_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION
);
-- Enable and enforce row-level security for "ocsp_status_harvest_cursor" table
ALTER TABLE "ocsp_status_harvest_cursor" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "ocsp_status_harvest_cursor" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "ocsp_status_harvest_cursor" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "oidc_providers" table
CREATE TABLE "oidc_providers" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "name" text NOT NULL,
  "client_id" text NOT NULL,
  "client_secret" text NOT NULL,
  "issuer_url" text NOT NULL,
  "backchannel_url" text NOT NULL,
  "redirect_url" text NOT NULL,
  "post_logout_url" text NOT NULL,
  "scopes" text[] NOT NULL,
  "max_skew" interval NOT NULL,
  "session_max_inactive" interval NOT NULL,
  "session_max_length" interval NOT NULL,
  "create_unknown_users" boolean NOT NULL,
  "create_unknown_roles" boolean NOT NULL,
  "x509_direct_grant_enabled" boolean NOT NULL DEFAULT false,
  "x509_cert_forward_header" text NOT NULL DEFAULT 'ssl-client-cert',
  PRIMARY KEY ("id"),
  CONSTRAINT "oidc_providers_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "oidc_providers_tenant_id_issuer_url_key" UNIQUE ("tenant_id", "issuer_url"),
  CONSTRAINT "oidc_providers_tenant_id_name_key" UNIQUE ("tenant_id", "name"),
  CONSTRAINT "oidc_providers_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "oidc_providers_name_check" CHECK (length(TRIM(BOTH FROM name)) > 0)
);
-- Enable and enforce row-level security for "oidc_providers" table
ALTER TABLE "oidc_providers" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "oidc_providers" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "oidc_providers" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "permissions" table
CREATE TABLE "permissions" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "role_id" uuid NOT NULL,
  "is_allowed" boolean NOT NULL,
  "resource_type" integer NOT NULL,
  "action_type" integer NOT NULL,
  "object_id" uuid NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "permissions_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "permissions_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "permissions_tenant_id_role_id_fkey" FOREIGN KEY ("tenant_id", "role_id") REFERENCES "roles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "hierarchy_integrity" CHECK (((object_id IS NULL) AND (action_type = 0)) OR (resource_type <> 0))
);
-- Create index "permissions_tenant_id_role_id_idx" to table: "permissions"
CREATE INDEX "permissions_tenant_id_role_id_idx" ON "permissions" ("tenant_id", "role_id");
-- Enable and enforce row-level security for "permissions" table
ALTER TABLE "permissions" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "permissions" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "permissions" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "protocol_configs" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "protocol_configs" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "publisher_outbox" table
CREATE TABLE "publisher_outbox" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL,
  "task_type" text NOT NULL,
  "task_queue" text NOT NULL,
  "payload" bytea NOT NULL,
  "available_at" timestamptz NOT NULL DEFAULT now(),
  "lease_token" uuid NULL,
  "attempts" integer NOT NULL DEFAULT 0,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("id"),
  CONSTRAINT "publisher_outbox_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION
);
-- Create index "publisher_outbox_tenant_id_available_at_id_idx" to table: "publisher_outbox"
CREATE INDEX "publisher_outbox_tenant_id_available_at_id_idx" ON "publisher_outbox" ("tenant_id", "available_at", "id");
-- Enable and enforce row-level security for "publisher_outbox" table
ALTER TABLE "publisher_outbox" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "publisher_outbox" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "publisher_outbox" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "publishers" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "publishers" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "revocation_info" table
CREATE TABLE "revocation_info" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "certificate_authority_id" uuid NOT NULL,
  "key_id" uuid NOT NULL,
  "certificate_id" uuid NULL,
  "serial_number" text NOT NULL,
  "serial_number_numeric" numeric NULL,
  "revoked_at" timestamptz NOT NULL,
  "revocation_reason" text NOT NULL,
  "partition_identifier" text NOT NULL,
  "not_after" timestamptz NULL,
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("id"),
  CONSTRAINT "revocation_info_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "revocation_info_tenant_id_certificate_authority_id_fkey" FOREIGN KEY ("tenant_id", "certificate_authority_id") REFERENCES "certificate_authorities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "revocation_info_tenant_id_certificate_id_fkey" FOREIGN KEY ("tenant_id", "certificate_id") REFERENCES "certificates" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "revocation_info_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "revocation_info_tenant_id_key_id_fkey" FOREIGN KEY ("tenant_id", "key_id") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "revocation_info_tenant_id_certificate_authority_id_key_id__idx1" to table: "revocation_info"
CREATE INDEX "revocation_info_tenant_id_certificate_authority_id_key_id__idx1" ON "revocation_info" ("tenant_id", "certificate_authority_id", "key_id", "serial_number_numeric");
-- Create index "revocation_info_tenant_id_certificate_authority_id_key_id_s_idx" to table: "revocation_info"
CREATE UNIQUE INDEX "revocation_info_tenant_id_certificate_authority_id_key_id_s_idx" ON "revocation_info" ("tenant_id", "certificate_authority_id", "key_id", "serial_number");
-- Create index "revocation_info_tenant_id_certificate_authority_id_revoked__idx" to table: "revocation_info"
CREATE INDEX "revocation_info_tenant_id_certificate_authority_id_revoked__idx" ON "revocation_info" ("tenant_id", "certificate_authority_id", "revoked_at" DESC);
-- Create index "revocation_info_tenant_id_certificate_id_idx" to table: "revocation_info"
CREATE UNIQUE INDEX "revocation_info_tenant_id_certificate_id_idx" ON "revocation_info" ("tenant_id", "certificate_id") WHERE (certificate_id IS NOT NULL);
-- Create index "revocation_info_tenant_id_updated_at_certificate_authority__idx" to table: "revocation_info"
CREATE INDEX "revocation_info_tenant_id_updated_at_certificate_authority__idx" ON "revocation_info" ("tenant_id", "updated_at", "certificate_authority_id", "key_id", "serial_number");
-- Enable and enforce row-level security for "revocation_info" table
ALTER TABLE "revocation_info" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "revocation_info" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "revocation_info" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "revocation_lists" table
CREATE TABLE "revocation_lists" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL DEFAULT generate_uuid(),
  "artifact" bytea NOT NULL,
  "certificate_authority_id" uuid NOT NULL,
  "number" numeric NOT NULL,
  "base_crl_number" numeric NULL,
  "is_delta" boolean NOT NULL DEFAULT false,
  "signing_key_id" uuid NOT NULL,
  "partition_identifier" text NOT NULL DEFAULT '',
  "this_update" timestamptz NOT NULL,
  "next_update" timestamptz NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "revocation_lists_tenant_id_certificate_authority_id_number__key" UNIQUE ("tenant_id", "certificate_authority_id", "number", "partition_identifier"),
  CONSTRAINT "revocation_lists_tenant_id_id_key" UNIQUE ("tenant_id", "id"),
  CONSTRAINT "revocation_lists_tenant_id_certificate_authority_id_fkey" FOREIGN KEY ("tenant_id", "certificate_authority_id") REFERENCES "certificate_authorities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "revocation_lists_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "revocation_lists_tenant_id_signing_key_id_fkey" FOREIGN KEY ("tenant_id", "signing_key_id") REFERENCES "keys" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "revocation_lists_artifact_check" CHECK (octet_length(artifact) > 0),
  CONSTRAINT "revocation_lists_check" CHECK (this_update < next_update),
  CONSTRAINT "revocation_lists_check1" CHECK ((is_delta AND (base_crl_number IS NOT NULL)) OR (NOT is_delta))
);
-- Create index "revocation_lists_tenant_id_certificate_authority_id_number_idx" to table: "revocation_lists"
CREATE INDEX "revocation_lists_tenant_id_certificate_authority_id_number_idx" ON "revocation_lists" ("tenant_id", "certificate_authority_id", "number" DESC);
-- Create index "revocation_lists_tenant_id_certificate_authority_id_partiti_idx" to table: "revocation_lists"
CREATE INDEX "revocation_lists_tenant_id_certificate_authority_id_partiti_idx" ON "revocation_lists" ("tenant_id", "certificate_authority_id", "partition_identifier", "number") WHERE (NOT is_delta);
-- Enable and enforce row-level security for "revocation_lists" table
ALTER TABLE "revocation_lists" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "revocation_lists" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "revocation_lists" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "roles" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "roles" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "task_logs" table
CREATE TABLE "task_logs" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" text NOT NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "task_type" text NOT NULL,
  "queue" text NOT NULL,
  "state" integer NOT NULL,
  "payload" text NULL,
  "result" text NULL,
  "last_err" text NULL,
  "retried" integer NOT NULL DEFAULT 0,
  "max_retries" integer NOT NULL DEFAULT 0,
  "next_run_at" timestamptz NULL,
  "completed_at" timestamptz NULL,
  PRIMARY KEY ("tenant_id", "id"),
  CONSTRAINT "task_logs_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION
);
-- Create index "task_logs_tenant_id_completed_at_idx" to table: "task_logs"
CREATE INDEX "task_logs_tenant_id_completed_at_idx" ON "task_logs" ("tenant_id", "completed_at");
-- Create index "task_logs_tenant_id_next_run_at_idx" to table: "task_logs"
CREATE INDEX "task_logs_tenant_id_next_run_at_idx" ON "task_logs" ("tenant_id", "next_run_at");
-- Create index "task_logs_tenant_id_queue_idx" to table: "task_logs"
CREATE INDEX "task_logs_tenant_id_queue_idx" ON "task_logs" ("tenant_id", "queue");
-- Create index "task_logs_tenant_id_state_idx" to table: "task_logs"
CREATE INDEX "task_logs_tenant_id_state_idx" ON "task_logs" ("tenant_id", "state");
-- Create index "task_logs_tenant_id_task_type_idx" to table: "task_logs"
CREATE INDEX "task_logs_tenant_id_task_type_idx" ON "task_logs" ("tenant_id", "task_type");
-- Enable and enforce row-level security for "task_logs" table
ALTER TABLE "task_logs" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "task_logs" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "task_logs" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "users" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "users" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "users_groups" table
CREATE TABLE "users_groups" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "user_id" uuid NOT NULL,
  "group_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "user_id", "group_id"),
  CONSTRAINT "users_groups_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "users_groups_tenant_id_group_id_fkey" FOREIGN KEY ("tenant_id", "group_id") REFERENCES "groups" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "users_groups_tenant_id_user_id_fkey" FOREIGN KEY ("tenant_id", "user_id") REFERENCES "users" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "users_groups_tenant_id_group_id_idx" to table: "users_groups"
CREATE INDEX "users_groups_tenant_id_group_id_idx" ON "users_groups" ("tenant_id", "group_id");
-- Enable and enforce row-level security for "users_groups" table
ALTER TABLE "users_groups" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "users_groups" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "users_groups" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "users_roles" table
CREATE TABLE "users_roles" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "user_id" uuid NOT NULL,
  "role_id" uuid NOT NULL,
  PRIMARY KEY ("tenant_id", "user_id", "role_id"),
  CONSTRAINT "users_roles_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "users_roles_tenant_id_role_id_fkey" FOREIGN KEY ("tenant_id", "role_id") REFERENCES "roles" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "users_roles_tenant_id_user_id_fkey" FOREIGN KEY ("tenant_id", "user_id") REFERENCES "users" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "users_roles_tenant_id_role_id_idx" to table: "users_roles"
CREATE INDEX "users_roles_tenant_id_role_id_idx" ON "users_roles" ("tenant_id", "role_id");
-- Enable and enforce row-level security for "users_roles" table
ALTER TABLE "users_roles" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "users_roles" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "users_roles" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "work_item_approvals" table
CREATE TABLE "work_item_approvals" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "work_item_id" uuid NOT NULL,
  "user_id" uuid NOT NULL,
  "username" text NOT NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("tenant_id", "work_item_id", "user_id"),
  CONSTRAINT "work_item_approvals_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "work_item_approvals_tenant_id_user_id_fkey" FOREIGN KEY ("tenant_id", "user_id") REFERENCES "users" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "work_item_approvals_tenant_id_work_item_id_fkey" FOREIGN KEY ("tenant_id", "work_item_id") REFERENCES "work_items" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "work_item_approvals_tenant_id_user_id_idx" to table: "work_item_approvals"
CREATE INDEX "work_item_approvals_tenant_id_user_id_idx" ON "work_item_approvals" ("tenant_id", "user_id");
-- Enable and enforce row-level security for "work_item_approvals" table
ALTER TABLE "work_item_approvals" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "work_item_approvals" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "work_item_approvals" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "work_items" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "work_items" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "clear_approval_profile_references" function
CREATE FUNCTION "clear_approval_profile_references" () RETURNS trigger LANGUAGE plpgsql AS $$
begin
    update certificate_profiles
    set add_edit_end_entity_approval_profile_id = null
    where tenant_id = old.tenant_id and add_edit_end_entity_approval_profile_id = old.id;

    update certificate_profiles
    set revocation_approval_profile_id = null
    where tenant_id = old.tenant_id and revocation_approval_profile_id = old.id;

    update certificate_profiles
    set key_recovery_approval_profile_id = null
    where tenant_id = old.tenant_id and key_recovery_approval_profile_id = old.id;

    update certificate_authorities
    set add_edit_end_entity_approval_profile_id = null
    where tenant_id = old.tenant_id and add_edit_end_entity_approval_profile_id = old.id;

    update certificate_authorities
    set revocation_approval_profile_id = null
    where tenant_id = old.tenant_id and revocation_approval_profile_id = old.id;

    update certificate_authorities
    set ca_activation_approval_profile_id = null
    where tenant_id = old.tenant_id and ca_activation_approval_profile_id = old.id;

    update certificate_authorities
    set key_recovery_approval_profile_id = null
    where tenant_id = old.tenant_id and key_recovery_approval_profile_id = old.id;

    return old;
end
$$;
-- Create trigger "clear_approval_profile_references_before_delete"
CREATE TRIGGER "clear_approval_profile_references_before_delete" BEFORE DELETE ON "approval_profiles" FOR EACH ROW EXECUTE FUNCTION "clear_approval_profile_references"();
-- Create "clear_certificate_references" function
CREATE FUNCTION "clear_certificate_references" () RETURNS trigger LANGUAGE plpgsql AS $$
begin
    update end_entity_key_recovery_data
    set certificate_id = null
    where tenant_id = old.tenant_id and certificate_id = old.id;

    update enrollment_requests
    set certificate_id = null
    where tenant_id = old.tenant_id and certificate_id = old.id;

    return old;
end
$$;
-- Create trigger "clear_certificate_references_before_delete"
CREATE TRIGGER "clear_certificate_references_before_delete" BEFORE DELETE ON "certificates" FOR EACH ROW EXECUTE FUNCTION "clear_certificate_references"();
-- Create "clear_end_entity_references" function
CREATE FUNCTION "clear_end_entity_references" () RETURNS trigger LANGUAGE plpgsql AS $$
begin
    update issued_certificates
    set end_entity_id = null
    where tenant_id = old.tenant_id and end_entity_id = old.id;

    return old;
end
$$;
-- Create trigger "clear_end_entity_references_before_delete"
CREATE TRIGGER "clear_end_entity_references_before_delete" BEFORE DELETE ON "end_entities" FOR EACH ROW EXECUTE FUNCTION "clear_end_entity_references"();
-- Create "ocsp_touch_issued_certificate_status" function
CREATE FUNCTION "ocsp_touch_issued_certificate_status" () RETURNS trigger LANGUAGE plpgsql AS $$
begin
    if new.certificate_id is not null then
        update issued_certificates
        set status_updated_at = now()
        where tenant_id = new.tenant_id
          and certificate_id = new.certificate_id;
    end if;
    return null;
end
$$;
-- Create trigger "trg_ocsp_revocation_issued_status"
CREATE TRIGGER "trg_ocsp_revocation_issued_status" AFTER INSERT OR UPDATE ON "revocation_info" FOR EACH ROW EXECUTE FUNCTION "ocsp_touch_issued_certificate_status"();
-- Create "clear_work_item_references" function
CREATE FUNCTION "clear_work_item_references" () RETURNS trigger LANGUAGE plpgsql AS $$
begin
    update enrollment_requests
    set work_item_id = null
    where tenant_id = old.tenant_id and work_item_id = old.id;

    return old;
end
$$;
-- Create trigger "clear_work_item_references_before_delete"
CREATE TRIGGER "clear_work_item_references_before_delete" BEFORE DELETE ON "work_items" FOR EACH ROW EXECUTE FUNCTION "clear_work_item_references"();
-- Create "otpki_endpoints" table
CREATE TABLE "otpki_endpoints" (
  "hostname" text NOT NULL,
  "tenant_id" uuid NOT NULL,
  "installation_id" uuid NOT NULL,
  "kind" text NOT NULL,
  "verified" boolean NOT NULL DEFAULT false,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("hostname"),
  CONSTRAINT "otpki_endpoints_tenant_id_installation_id_fkey" FOREIGN KEY ("tenant_id", "installation_id") REFERENCES "otpki_installations" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "otpki_endpoints_kind_check" CHECK (kind = ANY (ARRAY['regional'::text, 'alias'::text, 'custom'::text]))
);
-- Create "ocsp_certificate_status" view
CREATE VIEW "ocsp_certificate_status" (
  "certificate_id",
  "source_certificate_id",
  "status_updated_at",
  "issued_by_certificate_authority_id",
  "issuer_certificate_id",
  "issuer_link_certificate_id",
  "issuer_certificate_format",
  "issuer_certificate_data",
  "issuer_key_id",
  "certificate_format",
  "certificate_data",
  "serial_number",
  "serial_display",
  "status",
  "revoked_at",
  "revocation_reason",
  "not_before",
  "not_after",
  "crl_number",
  "crl_this_update"
) WITH (security_invoker) AS SELECT ri.id AS certificate_id,
    ri.certificate_id AS source_certificate_id,
    ri.updated_at AS status_updated_at,
    ri.certificate_authority_id AS issued_by_certificate_authority_id,
    COALESCE(iss.certificate_id, '00000000-0000-0000-0000-000000000000'::uuid) AS issuer_certificate_id,
    NULL::uuid AS issuer_link_certificate_id,
    icert.format AS issuer_certificate_format,
    icert.data AS issuer_certificate_data,
    ri.key_id AS issuer_key_id,
    c.format AS certificate_format,
    c.data AS certificate_data,
    ri.serial_number_numeric AS serial_number,
    ri.serial_number AS serial_display,
    'revoked'::text AS status,
    ri.revoked_at,
    ri.revocation_reason,
    c.not_before,
    COALESCE(c.not_after, ri.not_after) AS not_after,
    crl.number AS crl_number,
    crl.this_update AS crl_this_update
   FROM revocation_info ri
     LEFT JOIN certificates c ON c.id = ri.certificate_id
     LEFT JOIN LATERAL ( SELECT cac.certificate_id
           FROM certificate_authority_certificates cac
             JOIN certificates c2 ON c2.id = cac.certificate_id
          WHERE cac.certificate_authority_id = ri.certificate_authority_id AND (cac.key_id = ri.key_id OR cac.alternative_key_id = ri.key_id)
          ORDER BY (cac.retired_at IS NULL) DESC, cac.generation DESC NULLS LAST
         LIMIT 1) iss ON true
     LEFT JOIN certificates icert ON icert.id = iss.certificate_id
     LEFT JOIN LATERAL ( SELECT rl.number,
            rl.this_update
           FROM revocation_lists rl
          WHERE rl.certificate_authority_id = ri.certificate_authority_id AND rl.partition_identifier = ri.partition_identifier AND NOT rl.is_delta AND rl.this_update >= ri.revoked_at
          ORDER BY rl.number
         LIMIT 1) crl ON true
  WHERE NOT (EXISTS ( SELECT 1
           FROM issued_certificates ic
          WHERE ic.certificate_id = ri.certificate_id))
UNION ALL
 SELECT ic.certificate_id,
    ic.certificate_id AS source_certificate_id,
    ic.status_updated_at,
    ic.issued_by_certificate_authority_id,
    COALESCE(ci.issuer_certificate_id, iss.certificate_id, '00000000-0000-0000-0000-000000000000'::uuid) AS issuer_certificate_id,
    ci.issuer_certificate_id AS issuer_link_certificate_id,
    icert.format AS issuer_certificate_format,
    icert.data AS issuer_certificate_data,
    ic.issued_by_key_id AS issuer_key_id,
    c.format AS certificate_format,
    c.data AS certificate_data,
    COALESCE(cid.serial_number, c.serial_number_numeric) AS serial_number,
    c.serial_display,
        CASE
            WHEN ri.certificate_id IS NOT NULL OR rix.key_id IS NOT NULL THEN 'revoked'::text
            ELSE 'good'::text
        END AS status,
    COALESCE(ri.revoked_at, rix.revoked_at) AS revoked_at,
    COALESCE(ri.revocation_reason, rix.revocation_reason, ''::text) AS revocation_reason,
    c.not_before,
    c.not_after,
    crl.number AS crl_number,
    crl.this_update AS crl_this_update
   FROM issued_certificates ic
     JOIN certificates c ON c.id = ic.certificate_id
     LEFT JOIN certificate_issuers ci ON ci.certificate_id = ic.certificate_id
     LEFT JOIN LATERAL ( SELECT cac.certificate_id
           FROM certificate_authority_certificates cac
          WHERE cac.certificate_authority_id = ic.issued_by_certificate_authority_id AND (cac.key_id = ic.issued_by_key_id OR cac.alternative_key_id = ic.issued_by_key_id)
          ORDER BY (cac.retired_at IS NULL) DESC, cac.generation DESC NULLS LAST
         LIMIT 1) iss ON ci.issuer_certificate_id IS NULL
     LEFT JOIN certificates icert ON icert.id = COALESCE(ci.issuer_certificate_id, iss.certificate_id)
     LEFT JOIN LATERAL ( SELECT cids.serial_number
           FROM certificate_ids cids
          WHERE cids.certificate_id = ic.certificate_id
         LIMIT 1) cid ON true
     LEFT JOIN revocation_info ri ON ri.certificate_id = ic.certificate_id
     LEFT JOIN revocation_info rix ON ri.certificate_id IS NULL AND rix.certificate_id IS NULL AND rix.certificate_authority_id = ic.issued_by_certificate_authority_id AND rix.key_id = ic.issued_by_key_id AND rix.serial_number_numeric = c.serial_number_numeric
     LEFT JOIN LATERAL ( SELECT rl.number,
            rl.this_update
           FROM revocation_lists rl
          WHERE rl.certificate_authority_id = COALESCE(ri.certificate_authority_id, rix.certificate_authority_id) AND rl.partition_identifier = COALESCE(ri.partition_identifier, rix.partition_identifier) AND NOT rl.is_delta AND rl.this_update >= COALESCE(ri.revoked_at, rix.revoked_at)
          ORDER BY rl.number
         LIMIT 1) crl ON ri.certificate_id IS NOT NULL OR rix.key_id IS NOT NULL;
-- Seed "otpki_runtime" table
INSERT INTO "otpki_runtime" ("id", "mode", "region", "schema_version") VALUES
  (1, 'standalone', 'standalone', 1);
-- Seed "otpki_installations" table
INSERT INTO "otpki_installations" ("tenant_id", "id", "tenant_slug", "region", "state", "display_name", "config_version", "lifecycle_generation", "created_at", "updated_at") VALUES
  ('00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000001', 'standalone', 'standalone', 'active', '', 1, 0, '2026-10-24 02:49:16', '2026-10-24 02:49:16');
