-- apply standard tenant isolation policies after all tenant-owned tables exist.
do
$tenant_rls$
    declare
        target_table text;
    begin
        for target_table in select c.table_name
                            from information_schema.columns as c
                                     join information_schema.tables as t using (table_catalog, table_schema, table_name)
                            where c.table_schema = current_schema()
                              and c.column_name = 'tenant_id'
                              and t.table_type = 'BASE TABLE'
                              -- The provisioner reads and updates regional metadata outside tenant transactions.
                              and c.table_name <> 'otpki_installations'
            loop
                execute format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', target_table);
                execute format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', target_table);
                -- CREATE POLICY has no IF NOT EXISTS. Drop first so rerunning this
                -- script also updates policies if their definitions change.
                execute format('DROP POLICY IF EXISTS tenant_isolation ON %I', target_table);
                execute format('DROP POLICY IF EXISTS tenant_boundary ON %I', target_table);
                execute format($policy$
            CREATE POLICY tenant_isolation ON %I FOR ALL
            USING (tenant_id = NULLIF(current_setting('otpki.tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting('otpki.tenant_id', true), '')::uuid)
        $policy$, target_table);
                execute format($policy$
            CREATE POLICY tenant_boundary ON %I AS RESTRICTIVE FOR ALL TO PUBLIC
            USING (tenant_id = NULLIF(current_setting('otpki.tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting('otpki.tenant_id', true), '')::uuid)
        $policy$, target_table);
            end loop;
    end
$tenant_rls$;
