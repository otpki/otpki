package plugin

import (
	"maps"

	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"github.com/otpki/otpki/pkg/sdk/plugin/keydriver"
	publisher "github.com/otpki/otpki/pkg/sdk/plugin/publisher"
	"github.com/samber/oops"
)

// Registry contains all compile-time plugin contributions for one application
// instance. It is intentionally constructed and populated explicitly so tests
// can create isolated registries and run in parallel without global state.
type Registry struct {
	certificateAuthorities map[certificateauthority.ID]certificateauthority.Provider
	keyDrivers             map[keydriver.ID]keydriver.Plugin
	protocols              map[ProtocolID]Protocol
	publishers             map[string]publisher.PublisherSpec
	permissions            PermissionCatalog
	servicePrincipals      map[string]*authsdk.UserPrincipal
}

func NewRegistry() *Registry {
	return &Registry{
		certificateAuthorities: make(map[certificateauthority.ID]certificateauthority.Provider),
		keyDrivers:             make(map[keydriver.ID]keydriver.Plugin),
		protocols:              make(map[ProtocolID]Protocol),
		publishers:             make(map[string]publisher.PublisherSpec),
	}
}

func (r *Registry) RegisterCertificateAuthority(providerID certificateauthority.ID, provider certificateauthority.Provider) error {
	if r == nil {
		return oops.Errorf("plugin registry is nil")
	}
	if err := providerID.Validate(); err != nil {
		return err
	}
	if provider == nil {
		return oops.Errorf("certificate authority provider %s is nil", providerID)
	}
	if actualID := provider.ID(); actualID != providerID {
		return oops.Errorf("certificate authority provider ID %s does not match registration ID %s", actualID, providerID)
	}
	if r.certificateAuthorities == nil {
		r.certificateAuthorities = make(map[certificateauthority.ID]certificateauthority.Provider)
	}
	if _, exists := r.certificateAuthorities[providerID]; exists {
		return oops.Errorf("certificate authority provider %s is already registered", providerID)
	}
	permissions, err := mergePermissionContribution(r.permissions, provider)
	if err != nil {
		return oops.Errorf("register certificate authority provider %s permissions: %w", providerID, err)
	}
	principals, err := mergeServicePrincipalContribution(r.servicePrincipals, string(providerID), provider)
	if err != nil {
		return oops.Errorf("register certificate authority provider %s service principal: %w", providerID, err)
	}
	r.certificateAuthorities[providerID] = provider
	r.permissions = permissions
	r.servicePrincipals = principals
	return nil
}

func (r *Registry) CertificateAuthorities() map[certificateauthority.ID]certificateauthority.Provider {
	if r == nil {
		return nil
	}
	return maps.Clone(r.certificateAuthorities)
}

func (r *Registry) RegisterKeyDriver(driverID keydriver.ID, driver keydriver.Plugin) error {
	if r == nil {
		return oops.Errorf("plugin registry is nil")
	}
	if err := driverID.Validate(); err != nil {
		return err
	}
	if driver == nil {
		return oops.Errorf("key driver %s is nil", driverID)
	}
	if r.keyDrivers == nil {
		r.keyDrivers = make(map[keydriver.ID]keydriver.Plugin)
	}
	if _, exists := r.keyDrivers[driverID]; exists {
		return oops.Errorf("key driver %s is already registered", driverID)
	}
	permissions, err := mergePermissionContribution(r.permissions, driver)
	if err != nil {
		return oops.Errorf("register key driver %s permissions: %w", driverID, err)
	}
	principals, err := mergeServicePrincipalContribution(r.servicePrincipals, string(driverID), driver)
	if err != nil {
		return oops.Errorf("register key driver %s service principal: %w", driverID, err)
	}
	r.keyDrivers[driverID] = driver
	r.permissions = permissions
	r.servicePrincipals = principals
	return nil
}

// KeyDrivers returns a copy so callers cannot mutate registry state after
// registration has completed.
func (r *Registry) KeyDrivers() map[keydriver.ID]keydriver.Plugin {
	if r == nil {
		return nil
	}
	return maps.Clone(r.keyDrivers)
}

// RegisterProtocol adds a compile-time protocol implementation.
func (r *Registry) RegisterProtocol(id ProtocolID, protocol Protocol) error {
	if r == nil {
		return oops.Errorf("plugin registry is nil")
	}
	if err := id.Validate(); err != nil {
		return err
	}
	if protocol == nil {
		return oops.Errorf("protocol plugin %s is nil", id)
	}
	if r.protocols == nil {
		r.protocols = make(map[ProtocolID]Protocol)
	}
	if _, exists := r.protocols[id]; exists {
		return oops.Errorf("protocol plugin %s is already registered", id)
	}
	permissions, err := mergePermissionContribution(r.permissions, protocol)
	if err != nil {
		return oops.Errorf("register protocol plugin %s permissions: %w", id, err)
	}
	principals, err := mergeServicePrincipalContribution(r.servicePrincipals, string(id), protocol)
	if err != nil {
		return oops.Errorf("register protocol plugin %s service principal: %w", id, err)
	}
	r.protocols[id] = protocol
	r.permissions = permissions
	r.servicePrincipals = principals
	return nil
}

func (r *Registry) Protocols() map[ProtocolID]Protocol {
	if r == nil {
		return nil
	}
	return maps.Clone(r.protocols)
}

// Permissions returns a copy of all permission metadata contributed by
// compile-time plugins. Core resources remain generated from @auth annotations.
func (r *Registry) Permissions() PermissionCatalog {
	if r == nil {
		return PermissionCatalog{}
	}
	return r.permissions.Clone()
}

// RegisterPermissions allows compile-time contribution categories that are not
// represented by RegisterProtocol or RegisterKeyDriver to add permission
// metadata explicitly.
func (r *Registry) RegisterPermissions(catalog PermissionCatalog) error {
	if r == nil {
		return oops.Errorf("plugin registry is nil")
	}
	merged := r.permissions.Clone()
	if err := merged.Merge(catalog); err != nil {
		return err
	}
	r.permissions = merged
	return nil
}

// ServicePrincipals returns the robot identities contributed by registered
// plugins, keyed by registration ID. Plugins use these principals instead of
// the shared super-admin principal so internal operations run with
// least-privilege permissions and can be attributed to the plugin.
func (r *Registry) ServicePrincipals() map[string]*authsdk.UserPrincipal {
	if r == nil {
		return nil
	}
	return maps.Clone(r.servicePrincipals)
}

// ServicePrincipal returns the robot identity contributed under the given
// registration ID, if any.
func (r *Registry) ServicePrincipal(id string) (*authsdk.UserPrincipal, bool) {
	if r == nil {
		return nil, false
	}
	principal, ok := r.servicePrincipals[id]
	return principal, ok
}

func (r *Registry) RegisterPublisher(publisherType string, spec publisher.PublisherSpec) error {
	if r == nil {
		return oops.Errorf("plugin registry is nil")
	}
	if publisherType == "" {
		return oops.Errorf("publisher type is empty")
	}
	if spec.PublisherType != publisherType {
		return oops.Errorf("publisher spec type %q does not match registration type %q", spec.PublisherType, publisherType)
	}
	if spec.NewPublisher == nil {
		return oops.Errorf("publisher %s has no NewPublisher constructor", publisherType)
	}
	if spec.NewConfig == nil {
		return oops.Errorf("publisher %s has no NewConfig constructor", publisherType)
	}
	if r.publishers == nil {
		r.publishers = make(map[string]publisher.PublisherSpec)
	}
	if _, exists := r.publishers[publisherType]; exists {
		return oops.Errorf("publisher %s is already registered", publisherType)
	}
	principals, err := mergeServicePrincipalContribution(r.servicePrincipals, publisherType, spec)
	if err != nil {
		return oops.Errorf("register publisher %s service principal: %w", publisherType, err)
	}
	r.publishers[publisherType] = spec
	r.servicePrincipals = principals
	return nil
}

func (r *Registry) Publishers() map[string]publisher.PublisherSpec {
	if r == nil {
		return nil
	}
	return maps.Clone(r.publishers)
}

func mergePermissionContribution(current PermissionCatalog, value any) (PermissionCatalog, error) {
	merged := current.Clone()
	contributor, ok := value.(PermissionContributor)
	if !ok {
		return merged, nil
	}
	if err := merged.Merge(contributor.Permissions()); err != nil {
		return PermissionCatalog{}, err
	}
	return merged, nil
}
