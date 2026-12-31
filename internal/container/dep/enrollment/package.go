package enrollment

import (
	enrollerDep "github.com/otpki/otpki/internal/services/enrollment/enroller/dep"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	"github.com/samber/do/v2"
)

var Local = do.Package(
	enrollerDep.Local,
)

var Service = do.Package(
	do.Lazy(newServiceConfig),
)

func newServiceConfig(i do.Injector) ([]*reg.ServiceConfig, error) {
	conf := do.MustInvoke[config.Config](i)
	if !conf.App.EnrollmentService {
		// IS hosts the enroller data layer for remote ES consumers. the public
		// enroller API is an ES route and only registers where enrollment runs.
		return nil, nil
	}
	scopes := make([]*do.Scope, 0, 1) // constant 1 is the max num of services, not a hard cap
	scopes = append(scopes, i.Scope("enrollerSvcScope", enrollerDep.API))
	configs := make([]*reg.ServiceConfig, len(scopes))
	for j, scope := range scopes {
		configs[j] = do.MustInvoke[*reg.ServiceConfig](scope)
	}
	return configs, nil
}
