package publishers

import (
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/envcrypto"
)

var EncryptedPublisherFields = []envcrypto.Field[sqlDB.Publisher]{
	{
		Get:        func(m *sqlDB.Publisher) []byte { return m.ConfigData },
		Set:        func(m *sqlDB.Publisher, data []byte) { m.ConfigData = data },
		ErrContext: "publisher config payload",
	},
}
