package dependency

import (
	"context"

	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/pkg/config"
	"github.com/samber/do/v2"
)

// Provider is an interface for accessing dependencies from a specific
// service scope. This allows packages to work with dependencies from specific
// service instances (e.g., Issuance, Enrollment) rather than a global app scope.
type Provider interface {
	// Injector returns the dependency injector for this scope
	Injector() do.Injector

	// Context returns the context for this scope
	Context() context.Context

	// BaseConfig returns the configuration for this scope
	Config() config.Config

	// Logger returns the logger for this scope
	Logger() log.Logger
}

// ScopedProvider is a Provider backed by a specific do.Injector scope.
type ScopedProvider struct {
	injector do.Injector
	ctx      context.Context //nolint:containedctx // Provider.Context exposes this dependency scope's explicit lifetime and authority.
	config   config.Config
	logger   log.Logger
}

// NewScopedProvider creates a Provider from a specific injector scope.
func NewScopedProvider(ctx context.Context, injector do.Injector, config config.Config, logger log.Logger) *ScopedProvider {
	return &ScopedProvider{
		injector: injector,
		ctx:      ctx,
		config:   config,
		logger:   logger,
	}
}

func (p *ScopedProvider) Injector() do.Injector {
	return p.injector
}

func (p *ScopedProvider) Context() context.Context {
	return p.ctx
}

func (p *ScopedProvider) Config() config.Config {
	return p.config
}

func (p *ScopedProvider) Logger() log.Logger {
	return p.logger
}
