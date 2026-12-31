package dep

import (
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/internal/services/envcrypto/local"
	"github.com/otpki/otpki/pkg/config"
	"github.com/samber/do/v2"
)

var Package = do.Package(
	do.Lazy(newLocalService),
)

func newLocalService(i do.Injector) (envcrypto.Service, error) {
	db := do.MustInvoke[database.Querier](i)
	conf := do.MustInvoke[config.Config](i)
	return local.NewService(db, conf.Crypto.EncryptionPassword), nil
}
