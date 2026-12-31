package auth

import (
	"context"
	"encoding/json"

	"github.com/otpki/otpki/pkg/spfy/pulse"
)

const principalKey = "x-user-principal"

func init() {
	pulse.RegisterContextPropagator(NewPropagator())
}

// Propagator implements pulse.ContextPropagator for auth.UserPrincipal propagation.
type Propagator struct{}

// NewPropagator creates a new propagator for auth.UserPrincipal.
func NewPropagator() *Propagator {
	return &Propagator{}
}

// Extract pulls the UserPrincipal from context and returns it as a message property.
func (p *Propagator) Extract(ctx context.Context) map[string]string {
	principal, ok := UserPrincipalFromContext(ctx)
	if !ok || principal == nil {
		return nil
	}

	data, err := json.Marshal(principal)
	if err != nil {
		// silently skip on serialization error
		return nil
	}

	return map[string]string{
		principalKey: string(data),
	}
}

// Inject takes the principal from message properties and adds it to the context.
func (p *Propagator) Inject(ctx context.Context, properties map[string]string) context.Context {
	data, ok := properties[principalKey]
	if !ok || data == "" {
		return ctx
	}

	var principal UserPrincipal
	if err := json.Unmarshal([]byte(data), &principal); err != nil {
		// silently skip on deserialization error
		return ctx
	}

	return WithUserPrincipal(ctx, &principal)
}
