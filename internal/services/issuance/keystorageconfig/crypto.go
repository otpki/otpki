package keystorageconfig

import (
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/envcrypto"
)

var EncryptedKeyStorageConfigFields = []envcrypto.Field[sqlDB.KeyStorageConfig]{
	{
		Get:        func(m *sqlDB.KeyStorageConfig) []byte { return m.ConfigData },
		Set:        func(m *sqlDB.KeyStorageConfig, data []byte) { m.ConfigData = data },
		ErrContext: "key storage config payload",
	},
	{
		Get:        func(m *sqlDB.KeyStorageConfig) []byte { return m.PluginData },
		Set:        func(m *sqlDB.KeyStorageConfig, data []byte) { m.PluginData = data },
		ErrContext: "key storage config plugin payload",
	},
	{
		Get:        func(m *sqlDB.KeyStorageConfig) []byte { return m.AutoActivationCode },
		Set:        func(m *sqlDB.KeyStorageConfig, data []byte) { m.AutoActivationCode = data },
		ErrContext: "key storage auto activation code",
	},
}
