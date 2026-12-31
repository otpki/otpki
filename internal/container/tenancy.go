package container

import (
	"context"

	"github.com/otpki/otpki/pkg/tenancy"
	"github.com/samber/do/v2"
)

func newScopeSource(i do.Injector) (tenancy.Source, error) {
	_ = i // Only Enterprise resolves an installation registry.
	return tenancy.SourceFunc(func(context.Context) ([]tenancy.Scope, error) {
		return []tenancy.Scope{tenancy.Standalone()}, nil
	}), nil
}
