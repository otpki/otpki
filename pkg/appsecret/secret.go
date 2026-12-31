package appsecret

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"strings"
)

const Salt = "otpki/application-secrets/v1"

// DefaultEncryptionPassword keeps local development usable without configuring
// secrets. Deployments outside local development should supply their own value.
// TODO: Reject the public default outside explicit development setups. Provide
// secret provisioning and encrypted-data/key rotation before changing this default.
const DefaultEncryptionPassword = "dev-encryption-password-change-me" // #nosec G101 -- Public development bootstrap value.

type Config struct {
	EncryptionPassword string `mapstructure:"encryption_password" json:"encryption_password"`
}

func DefaultConfig() Config {
	return Config{EncryptionPassword: DefaultEncryptionPassword}
}

// WarnDefaultSecrets reports the development encryption password and any other
// development credential keys identified by the caller.
func (c Config) WarnDefaultSecrets(logger *slog.Logger, keys ...string) {
	if c.EncryptionPassword == DefaultEncryptionPassword {
		keys = append([]string{"crypto.encryption_password"}, keys...)
	}
	if len(keys) > 0 {
		logger.Warn("Using development defaults for secrets. Provide your own secret values before deploying outside local development.",
			"config_keys", strings.Join(keys, ", "))
	}
}

func (c Config) Validate() error {
	if len(c.EncryptionPassword) < 32 {
		return fmt.Errorf("crypto.encryption_password must contain at least 32 bytes: use a randomly generated password")
	}
	return nil
}

// Key uses HKDF-SHA256 with a versioned salt and a purpose within a deployment
// scope. Nodes sharing a regional PKI use the same password and region, service
// names and instance IDs deliberately do not affect the result.
func (c Config) Key(scope, purpose string) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, []byte(c.EncryptionPassword), []byte(Salt), scope+"/"+purpose, 32)
}
