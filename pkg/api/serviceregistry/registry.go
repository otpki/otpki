package serviceregistry

import (
	"maps"
	"net/http"
	"slices"

	"connectrpc.com/connect/v2"
)

// ServiceConfig holds a service shared by the RPC and REST transports.
type ServiceConfig struct {
	Name         string
	Server       *connect.Server
	RegisterHTTP func(*http.ServeMux, *connect.Server)
}

// NewService binds a generated registration and its implementation at compile time.
// Every transport dispatches through the same server and interceptor chain.
func NewService[T any](name string, register func(*connect.Server, T), implementation T, interceptors ...connect.ServerInterceptor) *ServiceConfig {
	server := connect.NewServer(interceptors...)
	register(server, implementation)
	return &ServiceConfig{Name: name, Server: server}
}

type ServiceRegistry struct {
	services map[string]*ServiceConfig
}

func NewServiceRegistry(services map[string]*ServiceConfig) *ServiceRegistry {
	return &ServiceRegistry{services: maps.Clone(services)}
}

func (s *ServiceRegistry) GetAllServices() map[string]*ServiceConfig {
	return maps.Clone(s.services)
}

func (s *ServiceRegistry) GetAllServiceNames() []string {
	return slices.Sorted(maps.Keys(s.services))
}
