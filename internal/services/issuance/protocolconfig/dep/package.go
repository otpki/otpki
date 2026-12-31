package dep

import (
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/issuance/protocolconfig"
	"github.com/otpki/otpki/internal/services/issuance/protocolconfig/local"
	"github.com/samber/do/v2"
)

var Local = do.Package(do.Lazy(newLocalStore))

func newLocalStore(i do.Injector) (protocolconfig.Store, error) {
	validator, _ := do.Invoke[protocolconfig.Validator](i)
	return local.NewStore(do.MustInvoke[database.Querier](i), validator), nil
}
