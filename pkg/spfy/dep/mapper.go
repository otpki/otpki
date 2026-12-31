package dep

import (
	"fmt"

	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/spfy/anchor"
	anchormemory "github.com/otpki/otpki/pkg/spfy/anchor/backends/memory"
	"github.com/otpki/otpki/pkg/spfy/pulse"
	pulsememory "github.com/otpki/otpki/pkg/spfy/pulse/backends/memory"
	"github.com/samber/do/v2"
)

type passthroughCodec struct{}

func (passthroughCodec) Marshal(v []byte) ([]byte, error) {
	return v, nil
}

func (passthroughCodec) Unmarshal(b []byte) ([]byte, error) {
	return b, nil
}

type stateStoreFactory[T any] func(
	i do.Injector,
	ssCfg config.StateStoreConfig,
	codec anchor.Codec[T],
) (anchor.Store[T], error)

type pubSubFactory func(
	i do.Injector,
	psCfg config.PubSubConfig,
) (pulse.Backend, error)

func newPubSub(i do.Injector) (pulse.Backend, error) {
	return NewPubSub(i)
}

func ByteStoreInjector(name string) func(i do.Injector) (anchor.Store[[]byte], error) {
	return func(i do.Injector) (anchor.Store[[]byte], error) {
		return NewStateStoreNamed(i, name, passthroughCodec{})
	}
}

func NewStateStoreNamed[T any](i do.Injector, name string, codec anchor.Codec[T]) (anchor.Store[T], error) {
	conf := do.MustInvoke[config.Config](i)
	ssCfg, ok := conf.StateStores.Store(name)
	if !ok {
		return nil, fmt.Errorf("unknown state store %q - the default store uses the empty name, anything else must be defined under statestore.custom", name)
	}

	if !ssCfg.Enabled {
		return anchormemory.New(ssCfg.Memory, codec), nil
	}

	stores, err := buildStateStores(i, ssCfg, codec, ssCfg.Backends)
	if err != nil {
		return nil, err
	}
	// a single configured backend needs no tiering, compose only when the
	// config actually layers stores
	store := stores[0]
	if len(stores) > 1 {
		store, err = anchor.NewTieredStore(stores...)
		if err != nil {
			return nil, err
		}
	}
	return store, nil
}

func buildStateStores[T any](
	i do.Injector,
	ssCfg config.StateStoreConfig,
	codec anchor.Codec[T],
	backends []config.StateStoreBackend,
) ([]anchor.Store[T], error) {
	factoriesByBackend := stateStoreFactories[T]()

	factories := make([]stateStoreFactory[T], 0, len(backends))
	for _, backend := range backends {
		if factory, ok := factoriesByBackend[backend]; ok {
			factories = append(factories, factory)
		}
	}

	if len(factories) == 0 {
		factories = append(
			factories,
			factoriesByBackend[config.StateStoreBackendMemory],
		)
	}

	stores := make([]anchor.Store[T], 0, len(factories))
	for _, factory := range factories {
		store, err := factory(i, ssCfg, codec)
		if err != nil {
			return nil, err
		}
		stores = append(stores, store)
	}

	return stores, nil
}

func NewPubSub(i do.Injector) (pulse.Backend, error) {
	conf := do.MustInvoke[config.Config](i)
	psCfg := conf.PubSub

	if !psCfg.Enabled {
		return pulsememory.New(psCfg.Memory), nil
	}

	factory, ok := pubSubFactories[psCfg.Backend]
	if !ok {
		factory = pubSubFactories[config.PubSubBackendMemory]
	}

	backend, err := factory(i, psCfg)
	if err != nil {
		return nil, err
	}
	return pulse.NewPropagatingBackend(backend), nil
}

func stateStoreFactories[T any]() map[config.StateStoreBackend]stateStoreFactory[T] {
	return map[config.StateStoreBackend]stateStoreFactory[T]{
		config.StateStoreBackendMemory: func(
			_ do.Injector,
			ssCfg config.StateStoreConfig,
			codec anchor.Codec[T],
		) (anchor.Store[T], error) {
			return anchormemory.New(ssCfg.Memory, codec), nil
		},
	}
}

var pubSubFactories = map[config.PubSubBackend]pubSubFactory{
	config.PubSubBackendMemory: func(
		_ do.Injector,
		psCfg config.PubSubConfig,
	) (pulse.Backend, error) {
		return pulsememory.New(psCfg.Memory), nil
	},
}
