package plugin

import (
	"maps"

	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/samber/oops"
)

// ServicePrincipalContributor is implemented by plugins that operate under
// their own robot identity instead of the shared super-admin principal. The
// returned principal carries the plugin's least-privilege permission set and
// is used to attribute the plugin's internal operations (and, later, audit
// log entries) to the plugin that performed them.
type ServicePrincipalContributor interface {
	ServicePrincipal() *authsdk.UserPrincipal
}

// mergeServicePrincipalContribution collects a plugin's service principal,
// keyed by the plugin's registration ID, when the registered value implements
// ServicePrincipalContributor.
func mergeServicePrincipalContribution(current map[string]*authsdk.UserPrincipal, id string, value any) (map[string]*authsdk.UserPrincipal, error) {
	merged := maps.Clone(current)
	if merged == nil {
		merged = make(map[string]*authsdk.UserPrincipal)
	}
	contributor, ok := value.(ServicePrincipalContributor)
	if !ok {
		return merged, nil
	}
	principal := contributor.ServicePrincipal()
	if principal == nil || principal.User == nil || principal.User.GetUsername() == "" {
		return nil, oops.Errorf("service principal for %s has no user identity", id)
	}
	for otherID, existing := range merged {
		if existing.User.GetUsername() == principal.User.GetUsername() {
			return nil, oops.Errorf(
				"service principal username %q for %s is already claimed by %s",
				principal.User.GetUsername(), id, otherID,
			)
		}
	}
	merged[id] = principal
	return merged, nil
}
