package dependency

import (
	"context"
	"sync"

	"github.com/otpki/otpki/pkg/cache"
	"github.com/otpki/otpki/pkg/config"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/otpki/otpki/pkg/spfy/anchor"
	anchormemory "github.com/otpki/otpki/pkg/spfy/anchor/backends/memory"
	"github.com/otpki/otpki/pkg/spfy/pulse"
	pulserpc "github.com/otpki/otpki/pkg/spfy/pulse/rpc"
	"github.com/samber/do/v2"
)

type Starter interface {
	Start()
}

type ClientConstructor[T any] func(pulse.Backend, ...pulserpc.ClientOption) T

func RPCClientInjector[T any](i do.Injector, constructorFn ClientConstructor[T], opts ...pulserpc.ClientOption) T {
	backend := do.MustInvoke[pulse.Backend](i)
	client := constructorFn(backend, opts...)
	return client
}

type ServerConstructor[T any] func(context.Context, pulse.Backend, T, ...pulserpc.ServerOption) (*pulserpc.Server, error)

func RPCServerInjector[T any](i do.Injector, constructorFn ServerConstructor[T], handler T) (*pulserpc.Server, error) {
	ctx := do.MustInvoke[context.Context](i)
	backend := do.MustInvoke[pulse.Backend](i)
	server, err := constructorFn(ctx, backend, handler)
	if err != nil {
		return server, err
	}
	return server, nil
}

// underlyingGetter is implemented by every wrapper layer, auth wrappers via
// authsdk.WrapperGetter and generated cache decorators alike so traversal
// can see through any number of layers
type underlyingGetter interface {
	GetUnderlying() any
}

// T is the service type being checked
// U is the local.Service type to check against
// Returns true if service T is local and authwrapped
func IsLocalAndAuthWrapped[T, U any](service T) bool {
	// the outermost layer must be an auth wrapper so authorization runs
	// before anything else, including the cache
	if _, ok := any(service).(authsdk.WrapperGetter); !ok {
		return false
	}
	// walk through any inner wrappers (generated cache decorators sit
	// between the auth wrapper and the store) until a non-wrapper is found
	current := any(service)
	for {
		getter, ok := current.(underlyingGetter)
		if !ok {
			_, ok = current.(*U)
			return ok // we can use the privileged API if ok
		}
		current = getter.GetUnderlying()
	}
}

// ResolveNamedStore returns the anchor byte store registered under name,
// falling back to an in-memory store when the injector cannot resolve it
// (e.g. unit tests that never registered the state-store services)
func ResolveNamedStore(i do.Injector, name string) anchor.Store[[]byte] {
	conf := do.MustInvoke[config.Config](i)
	backend, err := do.InvokeNamed[anchor.Store[[]byte]](i, name)
	if err != nil {
		backend = anchormemory.New[[]byte](conf.StateStores.Memory, anchor.BytesCodec{})
	}
	return backend
}

// CacheStoreName resolves the store name a cache purpose binds to. its own
// config when set, else the statestore.cache destination. empty means no
// shared backend was asked for - CacheStoreBackend then chooses local
// memory or the default store depending on what carries invalidations
func CacheStoreName(conf config.Config, binding config.PurposeBinding) string {
	if binding.Config != "" {
		return binding.Config
	}
	return conf.StateStores.Cache
}

// CacheStoreBackend resolves where a cache binding's entries live: the
// named state store when bound. unbound caches go local only when a real
// broker carries flushes to peers (PubSub.Enabled selects one - a disabled
// pubsub is an in-process memory backend that reaches no replicas) - without
// one the default state store is the propagation medium, so entries live
// there and a flush still reaches every instance through the store itself.
// callers building their own cache types (session/token sliding caches)
// should use this rather than resolving the name themselves
func CacheStoreBackend(i do.Injector, conf config.Config, binding config.PurposeBinding) anchor.Store[[]byte] {
	if name := CacheStoreName(conf, binding); name != "" {
		return ResolveNamedStore(i, name)
	}
	if conf.PubSub.Enabled && invalidationBus(i) != nil {
		return sharedLocalCacheStore(i)
	}
	return ResolveNamedStore(i, "")
}

// invalidationBusName is the injector service holding the app's shared
// cache invalidation bus. every cache attaches to it so an app's ~30 caches
// share one broker subscription instead of opening one each
const invalidationBusName = "otpki.cache.invalidation_bus"

// localCacheStoreName is the injector service holding the memory store that
// backs caches which never bound a named state store. sharing one local
// backend keeps prefix scans consistent and lets WatchPrefixes fire on any
// cache's markers, peers or not
const localCacheStoreName = "otpki.cache.local_store"

// cacheDI makes the provide-if-missing below atomic. do panics on a
// duplicate Provide, and StoreCache runs under concurrent lazy providers
var cacheDI sync.Mutex

// invalidationBus resolves the app's shared InvalidationBus, providing it
// lazily on first use so it shuts down with the injector. a runtime without
// a pulse backend has no channel carrying flushes to peers, so it returns
// nil and caches stay on the shared store that propagates by deletion
func invalidationBus(i do.Injector) *cache.InvalidationBus {
	if bus, err := do.InvokeNamed[*cache.InvalidationBus](i, invalidationBusName); err == nil {
		return bus
	}
	cacheDI.Lock()
	defer cacheDI.Unlock()
	if bus, err := do.InvokeNamed[*cache.InvalidationBus](i, invalidationBusName); err == nil {
		return bus
	}
	do.ProvideNamed(i, invalidationBusName, func(i do.Injector) (*cache.InvalidationBus, error) {
		backend, err := do.Invoke[pulse.Backend](i)
		if err != nil {
			return nil, err
		}
		conf := do.MustInvoke[config.Config](i)
		return cache.NewInvalidationBus(backend, cache.InvalidateSubject(conf.App.Keyspace.Key("cache"))), nil
	})
	bus, err := do.InvokeNamed[*cache.InvalidationBus](i, invalidationBusName)
	if err != nil {
		return nil
	}
	return bus
}

// sharedLocalCacheStore resolves the memory store backing unbound caches,
// providing it lazily on first use. entries stay in-process: reads cost a
// map hit instead of a state-store round trip, and invalidations between
// instances ride the bus
func sharedLocalCacheStore(i do.Injector) anchor.Store[[]byte] {
	if store, err := do.InvokeNamed[anchor.Store[[]byte]](i, localCacheStoreName); err == nil {
		return store
	}
	cacheDI.Lock()
	defer cacheDI.Unlock()
	if store, err := do.InvokeNamed[anchor.Store[[]byte]](i, localCacheStoreName); err == nil {
		return store
	}
	do.ProvideNamed(i, localCacheStoreName, func(i do.Injector) (anchor.Store[[]byte], error) {
		conf := do.MustInvoke[config.Config](i)
		store := anchormemory.New[[]byte](conf.StateStores.Memory, anchor.BytesCodec{})
		return store, nil
	})
	store, err := do.InvokeNamed[anchor.Store[[]byte]](i, localCacheStoreName)
	if err != nil {
		return nil
	}
	return store
}
