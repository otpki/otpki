env "test" {
  dev = "docker://postgres/17/dev?search_path=public"

  schema {
    src = "file://internal/database/schema"
  }

  data {
    mode    = INSERT
    include = ["otpki_runtime", "otpki_installations"]
  }

  migration {
    dir = "file://internal/database/migrations"
  }

  lint {
    latest = 1
    non_linear {
      error   = true
      on_edit = WARN
    }
  }

  test {
    migrate {
      src = ["internal/database/tests"]
    }
  }
}
