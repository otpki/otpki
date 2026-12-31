package validation

import (
	certificateDep "github.com/otpki/otpki/internal/services/validation/certificate/dep"
	revocationListDep "github.com/otpki/otpki/internal/services/validation/revocationlist/dep"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/samber/do/v2"
)

var Local = do.Package(
	revocationListDep.Local,
	certificateDep.Local,
)

var Service = do.Package(
	do.Lazy(newServiceConfig),
)

func newServiceConfig(i do.Injector) ([]*reg.ServiceConfig, error) {
	scopes := make([]*do.Scope, 0, 2) // constant 1 is the max num of services, not a hard cap
	scopes = append(scopes, i.Scope("revocationListSvcScope", revocationListDep.API))
	scopes = append(scopes, i.Scope("certificateSvcScope", certificateDep.API))
	configs := make([]*reg.ServiceConfig, len(scopes))
	for j, scope := range scopes {
		configs[j] = do.MustInvoke[*reg.ServiceConfig](scope)
	}
	return configs, nil
}
