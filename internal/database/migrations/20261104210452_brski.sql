-- Create "brski_exchanges" table
CREATE TABLE "brski_exchanges" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL,
  "config_id" uuid NOT NULL,
  "issuer" bytea NOT NULL,
  "serial" text NOT NULL,
  "request_digest" bytea NOT NULL,
  "nonce_key" bytea NOT NULL,
  "active" boolean NOT NULL,
  "expires_at" timestamptz NOT NULL,
  "retain_until" timestamptz NOT NULL,
  "payload" jsonb NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "brski_exchanges_tenant_id_config_id_issuer_serial_nonce_key_key" UNIQUE ("tenant_id", "config_id", "issuer", "serial", "nonce_key"),
  CONSTRAINT "brski_exchanges_tenant_id_config_id_issuer_serial_request_d_key" UNIQUE ("tenant_id", "config_id", "issuer", "serial", "request_digest"),
  CONSTRAINT "brski_exchanges_tenant_id_id_config_id_issuer_serial_key" UNIQUE ("tenant_id", "id", "config_id", "issuer", "serial"),
  CONSTRAINT "brski_exchanges_tenant_id_config_id_fkey" FOREIGN KEY ("tenant_id", "config_id") REFERENCES "protocol_configs" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "brski_exchanges_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "brski_exchanges_issuer_check" CHECK (octet_length(issuer) = 32),
  CONSTRAINT "brski_exchanges_request_digest_check" CHECK (octet_length(request_digest) = 32)
);
-- Create index "brski_exchange_retention" to table: "brski_exchanges"
CREATE INDEX "brski_exchange_retention" ON "brski_exchanges" ("tenant_id", "retain_until");
-- Create index "brski_one_active_exchange" to table: "brski_exchanges"
CREATE UNIQUE INDEX "brski_one_active_exchange" ON "brski_exchanges" ("tenant_id", "config_id", "issuer", "serial") WHERE active;
-- Enable and enforce row-level security for "brski_exchanges" table
ALTER TABLE "brski_exchanges" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "brski_enrollments" table
CREATE TABLE "brski_enrollments" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL,
  "config_id" uuid NOT NULL,
  "issuer" bytea NOT NULL,
  "serial" text NOT NULL,
  "exchange_id" uuid NOT NULL,
  "protocol" text NOT NULL,
  "request_digest" bytea NOT NULL,
  "transaction_id" bytea NULL,
  "payload" jsonb NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "brski_enrollments_tenant_id_config_id_issuer_serial_protoco_key" UNIQUE ("tenant_id", "config_id", "issuer", "serial", "protocol", "request_digest"),
  CONSTRAINT "brski_enrollments_tenant_id_config_id_fkey" FOREIGN KEY ("tenant_id", "config_id") REFERENCES "protocol_configs" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "brski_enrollments_tenant_id_exchange_id_config_id_issuer_s_fkey" FOREIGN KEY ("tenant_id", "exchange_id", "config_id", "issuer", "serial") REFERENCES "brski_exchanges" ("tenant_id", "id", "config_id", "issuer", "serial") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "brski_enrollments_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "brski_enrollments_issuer_check" CHECK (octet_length(issuer) = 32),
  CONSTRAINT "brski_enrollments_protocol_check" CHECK (protocol = ANY (ARRAY['est'::text, 'cmp'::text])),
  CONSTRAINT "brski_enrollments_request_digest_check" CHECK (octet_length(request_digest) = 32)
);
-- Create index "brski_enrollments_tenant_id_config_id_issuer_serial_protoco_idx" to table: "brski_enrollments"
CREATE UNIQUE INDEX "brski_enrollments_tenant_id_config_id_issuer_serial_protoco_idx" ON "brski_enrollments" ("tenant_id", "config_id", "issuer", "serial", "protocol", "transaction_id") WHERE (transaction_id IS NOT NULL);
-- Enable and enforce row-level security for "brski_enrollments" table
ALTER TABLE "brski_enrollments" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "brski_enrollments" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "brski_enrollments" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "brski_entity_bindings" table
CREATE TABLE "brski_entity_bindings" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "config_id" uuid NOT NULL,
  "issuer" bytea NOT NULL,
  "serial" text NOT NULL,
  "end_entity_id" uuid NULL,
  "live_end_entity_id" uuid NULL,
  "bound" boolean NOT NULL DEFAULT false,
  "binding_exchange_id" uuid NULL,
  PRIMARY KEY ("tenant_id", "config_id", "issuer", "serial"),
  CONSTRAINT "brski_entity_bindings_tenant_id_config_id_fkey" FOREIGN KEY ("tenant_id", "config_id") REFERENCES "protocol_configs" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "brski_entity_bindings_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "brski_entity_bindings_tenant_id_live_end_entity_id_fkey" FOREIGN KEY ("tenant_id", "live_end_entity_id") REFERENCES "end_entities" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "brski_entity_bindings_check" CHECK ((NOT bound) OR (end_entity_id IS NOT NULL)),
  CONSTRAINT "brski_entity_bindings_check1" CHECK ((live_end_entity_id IS NULL) OR (bound AND (live_end_entity_id = end_entity_id))),
  CONSTRAINT "brski_entity_bindings_issuer_check" CHECK (octet_length(issuer) = 32)
);
-- Enable and enforce row-level security for "brski_entity_bindings" table
ALTER TABLE "brski_entity_bindings" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "brski_entity_bindings" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "brski_entity_bindings" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "brski_exchanges" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "brski_exchanges" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "brski_masa_issuances" table
CREATE TABLE "brski_masa_issuances" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL,
  "config_id" uuid NOT NULL,
  "issuer" bytea NOT NULL,
  "serial" text NOT NULL,
  "request_digest" bytea NOT NULL,
  "nonce_key" bytea NOT NULL,
  "payload" bytea NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "brski_masa_issuances_tenant_id_config_id_issuer_serial_nonc_key" UNIQUE ("tenant_id", "config_id", "issuer", "serial", "nonce_key"),
  CONSTRAINT "brski_masa_issuances_tenant_id_config_id_issuer_serial_requ_key" UNIQUE ("tenant_id", "config_id", "issuer", "serial", "request_digest"),
  CONSTRAINT "brski_masa_issuances_tenant_id_id_config_id_issuer_serial_key" UNIQUE ("tenant_id", "id", "config_id", "issuer", "serial"),
  CONSTRAINT "brski_masa_issuances_tenant_id_config_id_fkey" FOREIGN KEY ("tenant_id", "config_id") REFERENCES "protocol_configs" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "brski_masa_issuances_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "brski_masa_issuances_issuer_check" CHECK (octet_length(issuer) = 32),
  CONSTRAINT "brski_masa_issuances_request_digest_check" CHECK (octet_length(request_digest) = 32)
);
-- Enable and enforce row-level security for "brski_masa_issuances" table
ALTER TABLE "brski_masa_issuances" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create "brski_masa_audit" table
CREATE TABLE "brski_masa_audit" (
  "tenant_id" "otpki_tenant_id" NOT NULL,
  "id" uuid NOT NULL,
  "config_id" uuid NOT NULL,
  "issuer" bytea NOT NULL,
  "serial" text NOT NULL,
  "requester_fingerprint" bytea NOT NULL,
  "event" bytea NOT NULL,
  "created_at" timestamptz NOT NULL,
  "retain_until" timestamptz NULL,
  "max_records" integer NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "brski_masa_audit_tenant_id_config_id_fkey" FOREIGN KEY ("tenant_id", "config_id") REFERENCES "protocol_configs" ("tenant_id", "id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "brski_masa_audit_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "otpki_installations" ("tenant_id") ON UPDATE NO ACTION ON DELETE NO ACTION,
  CONSTRAINT "brski_masa_audit_tenant_id_id_config_id_issuer_serial_fkey" FOREIGN KEY ("tenant_id", "id", "config_id", "issuer", "serial") REFERENCES "brski_masa_issuances" ("tenant_id", "id", "config_id", "issuer", "serial") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "brski_masa_audit_issuer_check" CHECK (octet_length(issuer) = 32),
  CONSTRAINT "brski_masa_audit_max_records_check" CHECK (max_records > 0),
  CONSTRAINT "brski_masa_audit_requester_fingerprint_check" CHECK (octet_length(requester_fingerprint) = 32)
);
-- Create index "brski_masa_audit_tenant_id_config_id_issuer_serial_created__idx" to table: "brski_masa_audit"
CREATE INDEX "brski_masa_audit_tenant_id_config_id_issuer_serial_created__idx" ON "brski_masa_audit" ("tenant_id", "config_id", "issuer", "serial", "created_at");
-- Enable and enforce row-level security for "brski_masa_audit" table
ALTER TABLE "brski_masa_audit" ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "brski_masa_audit" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "brski_masa_audit" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_boundary"
CREATE POLICY "tenant_boundary" ON "brski_masa_issuances" AS RESTRICTIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create policy "tenant_isolation"
CREATE POLICY "tenant_isolation" ON "brski_masa_issuances" AS PERMISSIVE FOR ALL TO PUBLIC USING ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid) WITH CHECK ((tenant_id)::uuid = (NULLIF(current_setting('otpki.tenant_id'::text, true), ''::text))::uuid);
-- Create "clear_brski_entity_reference" function
CREATE FUNCTION "clear_brski_entity_reference" () RETURNS trigger LANGUAGE plpgsql AS $$
begin
    update brski_entity_bindings
    set live_end_entity_id=null
    where tenant_id = old.tenant_id and live_end_entity_id = old.id;
    return old;
end
$$;
-- Create trigger "clear_brski_entity_reference_before_delete"
CREATE TRIGGER "clear_brski_entity_reference_before_delete" BEFORE DELETE ON "end_entities" FOR EACH ROW EXECUTE FUNCTION "clear_brski_entity_reference"();
