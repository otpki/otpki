package config

import (
	anchormemory "github.com/otpki/otpki/pkg/spfy/anchor/backends/memory"
	"github.com/otpki/otpki/pkg/spfy/clientcfg"
	pulsememory "github.com/otpki/otpki/pkg/spfy/pulse/backends/memory"
	"github.com/samber/oops"
)

type StateStoreBackend string

const (
	StateStoreBackendMemory StateStoreBackend = "memory"
)

func (b *StateStoreBackend) UnmarshalText(text []byte) error {
	value := StateStoreBackend(text)
	switch value {
	case StateStoreBackendMemory:
		*b = value
		return nil
	default:
		return oops.Errorf("invalid state store backend %q", string(text))
	}
}

type PubSubBackend string

const (
	PubSubBackendMemory PubSubBackend = "memory"
)

func (b *PubSubBackend) UnmarshalText(text []byte) error {
	value := PubSubBackend(text)
	switch value {
	case PubSubBackendMemory:
		*b = value
		return nil
	default:
		return oops.Errorf("invalid pubsub backend %q", string(text))
	}
}

type BackendsConfig struct {
	Postgres clientcfg.PostgresClientConfig `mapstructure:"postgres"`
}

func DefaultBackendsConfig() BackendsConfig {
	return BackendsConfig{
		Postgres: clientcfg.DefaultPostgresClientConfig(),
	}
}

type StateStoreConfig struct {
	Enabled  bool                `mapstructure:"enabled"`
	Backends []StateStoreBackend `mapstructure:"backends"`
	Memory   anchormemory.Config `mapstructure:"memory"`
}

func DefaultStateStoreConfig() StateStoreConfig {
	return DefaultStateStoreConfigWithBackends([]StateStoreBackend{StateStoreBackendMemory})
}

func DefaultStateStoreConfigWithBackends(tieredSelection []StateStoreBackend) StateStoreConfig {
	return StateStoreConfig{
		Enabled:  true,
		Backends: tieredSelection,
		Memory:   anchormemory.DefaultConfig(),
	}
}

type PubSubConfig struct {
	Enabled bool          `mapstructure:"enabled"`
	Backend PubSubBackend `mapstructure:"backend"`

	Memory pulsememory.Config `mapstructure:"memory"`
}

func DefaultPubSubConfig() PubSubConfig {
	return PubSubConfig{
		Enabled: true,
		Backend: PubSubBackendMemory,

		Memory: pulsememory.DefaultConfig(),
	}
}
