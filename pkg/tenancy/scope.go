package tenancy

import (
	"context"
	"errors"

	"github.com/google/uuid"
)

const StandaloneID = "00000000-0000-0000-0000-000000000001"

var (
	ErrMissingScope  = errors.New("installation scope is required")
	ErrInvalidScope  = errors.New("invalid installation scope")
	ErrScopeMismatch = errors.New("installation scope mismatch")
)

// identifies the tenant and installation an operation belongs to
type Scope struct {
	tenant       string
	installation string
	region       string
}

func New(tenant, installation, region string) (Scope, error) {
	if !ValidID(tenant) || !ValidID(installation) || !ValidLabel(region) {
		return Scope{}, ErrInvalidScope
	}
	return Scope{
		tenant:       tenant,
		installation: installation,
		region:       region,
	}, nil
}

func Standalone() Scope {
	return Scope{
		tenant:       StandaloneID,
		installation: StandaloneID,
		region:       "standalone",
	}
}

func (s Scope) TenantID() string {
	return s.tenant
}

func (s Scope) InstallationID() string {
	return s.installation
}

func (s Scope) Region() string {
	return s.region
}

func (s Scope) IsStandalone() bool {
	return s == Standalone()
}

func (s Scope) Valid() bool {
	return ValidID(s.tenant) && ValidID(s.installation) && ValidLabel(s.region)
}

func (s Scope) Namespace() string {
	return "tenants/" + s.tenant + "/installations/" + s.installation + "/"
}

func (s Scope) CacheKey(key string) string {
	return s.Namespace() + key
}

type key struct{}

func WithScope(ctx context.Context, scope Scope) context.Context {
	if !scope.Valid() {
		panic("invalid scope")
	}
	return context.WithValue(ctx, key{}, scope)
}

func FromContext(ctx context.Context) (Scope, bool) {
	s, ok := ctx.Value(key{}).(Scope)
	return s, ok && s.Valid()
}

func Require(ctx context.Context) (Scope, error) {
	if s, ok := FromContext(ctx); ok {
		return s, nil
	}
	return Scope{}, ErrMissingScope
}

// use standalone when there is no scope in the context
func OrStandalone(ctx context.Context) Scope {
	if s, ok := FromContext(ctx); ok {
		return s
	}
	return Standalone()
}

// adds trusted local metadata to a scope
type ContextSource interface {
	ContextFor(context.Context, Scope) (context.Context, error)
}

type Source interface {
	Scopes(context.Context) ([]Scope, error)
}

type SourceFunc func(context.Context) ([]Scope, error)

func (f SourceFunc) Scopes(ctx context.Context) ([]Scope, error) { return f(ctx) }

func ContextFor(ctx context.Context, source Source, s Scope) (context.Context, error) {
	ctx = WithScope(ctx, s)
	if local, ok := source.(ContextSource); ok {
		return local.ContextFor(ctx, s)
	}
	return ctx, nil
}

// limits which scopes this process can use
type Policy struct {
	Required bool
	Region   string
}

func (p Policy) Resolve(ctx context.Context) (Scope, error) {
	s, ok := FromContext(ctx)
	if !ok {
		// if we couldn't get the scope, but the policy requires it
		if p.Required {
			return Scope{}, ErrMissingScope
		}
		// if the policy doesn't require a scope, return standalone
		return Standalone(), nil
	}

	// we got a scope, but it's not required
	if !p.Required {
		// if the scope is not standalone, return an error
		// we do not allow region scoping when the policy doesn't require it
		if !s.IsStandalone() {
			return Scope{}, ErrScopeMismatch
		}
		// the policy doesn't require a region, so we're done
		return s, nil
	}
	// the policy requires a region, so we must check it
	if s.IsStandalone() || s.Region() != p.Region {
		return Scope{}, ErrScopeMismatch
	}
	return s, nil
}

func ValidID(id string) bool {
	value, err := uuid.Parse(id)
	return err == nil && value != uuid.Nil && value.String() == id
}

func ValidLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

func NewID() string {
	return uuid.Must(uuid.NewV7()).String()
}
