-- Modify "end_entities" table
ALTER TABLE "end_entities" DROP CONSTRAINT "end_entities_login_id_check", ADD CONSTRAINT "end_entities_login_id_check" CHECK ((length(TRIM(BOTH FROM login_id)) >= 3) AND (length(TRIM(BOTH FROM login_id)) <= 255));
