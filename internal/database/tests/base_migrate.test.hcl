test "migrate" "Initial schema state, no data" {
  # No schema set before this, no data to insert
  migrate {
    to = "20260817204240"
  }
  # test presense of expected tables after migration
  exec {
    sql    = "SELECT * FROM groups"
    format = table
    output = ""
  }
  exec {
    sql    = "SELECT * FROM issued_certificates"
    format = table
    output = ""
  }
  exec {
    sql    = "SELECT * FROM certificate_authorities"
    format = table
    output = ""
  }
  exec {
    sql    = "SELECT * FROM certificate_profiles"
    format = table
    output = ""
  }

  # Very basic validation of a table
  exec {
    sql = <<-SQL
     INSERT INTO key_storage_configs(
        name,
        description,
        key_driver_type,
        config_data,
        plugin_data,
        enable_activation,
        auto_activation,
        auto_activation_code,
        verify_activation,
        activation_code_to_verify
    ) VALUES (
        'test', 'description', 'softdbkms', ''::bytea, ''::bytea, false, false, '', false, '' 
    );
    SQL
  }
  exec {
    sql    = <<-SQL
      SELECT name, description, key_driver_type FROM key_storage_configs;
    SQL
    format = table
    output = <<-TAB
       name | description | key_driver_type 
      ------+-------------+-----------------
       test | description | softdbkms       
    TAB
  }

  # Test uuidv7 function
  exec {
    sql = "SELECT generate_uuid()"

    match = <<-REGEX
      ^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$
    REGEX
  }
}