package plugin

import (
	"context"
	"fmt"
	"net"
	"net/http"

	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/sdk/plugin/internal/identifier"
	"github.com/samber/do/v2"
)

type ProtocolID string

func ParseProtocolID(value string) (ProtocolID, error) {
	parsed, err := identifier.Parse(value, "protocol plugin")
	if err != nil {
		return "", err
	}
	return ProtocolID(parsed), nil
}

func (id ProtocolID) String() string { return string(id) }

func (id ProtocolID) Validate() error {
	_, err := ParseProtocolID(string(id))
	return err
}

type Protocol interface {
	Configure(do.Injector, config.Config) error
}

type NetworkContributor interface {
	Network(do.Injector, config.Config) (Network, error)
}

type Network struct {
	ConnectRPC []*reg.ServiceConfig
	HTTP       []HTTP
	TCP        []TCP
	UDP        []UDP
}

type HTTP struct {
	Name     string
	Register func(*http.ServeMux) error
	// Resolve claims a shared path for the current tenant/config, nil means unowned
	// Register and shared Patterns/Resolve are mutually exclusive.
	Patterns []string
	Resolve  func(context.Context, string) (http.Handler, error)
	// Owner groups real and collision-only claims, empty defaults to Name.
	Owner         string
	CollisionOnly bool
}

type TCP struct {
	Name         string
	Network      string
	Address      string
	ListenConfig net.ListenConfig
	Serve        func(context.Context, net.Listener) error
}

type UDP struct {
	Name         string
	Network      string
	Address      string
	ListenConfig net.ListenConfig
	Serve        func(context.Context, net.PacketConn) error
}

func (n *Network) Merge(other Network) error {
	if n == nil {
		return fmt.Errorf("protocol network is nil")
	}
	combined := Network{
		ConnectRPC: append(append([]*reg.ServiceConfig{}, n.ConnectRPC...), other.ConnectRPC...),
		HTTP:       append(append([]HTTP{}, n.HTTP...), other.HTTP...),
		TCP:        append(append([]TCP{}, n.TCP...), other.TCP...),
		UDP:        append(append([]UDP{}, n.UDP...), other.UDP...),
	}
	if err := combined.Validate(); err != nil {
		return err
	}
	*n = combined
	return nil
}

func (n *Network) Validate() error {
	names := make(map[string]string)
	claim := func(kind, name string) error {
		if name == "" {
			return fmt.Errorf("%s contribution name is required", kind)
		}
		if previous, exists := names[name]; exists {
			return fmt.Errorf("duplicate protocol network contribution %q (%s and %s)", name, previous, kind)
		}
		names[name] = kind
		return nil
	}

	for _, service := range n.ConnectRPC {
		if service == nil {
			return fmt.Errorf("ConnectRPC service contribution is nil")
		}
		if err := claim("ConnectRPC", service.Name); err != nil {
			return err
		}
	}
	for _, endpoint := range n.HTTP {
		if err := claim("HTTP", endpoint.Name); err != nil {
			return err
		}
		if endpoint.Register != nil {
			if endpoint.Resolve != nil || len(endpoint.Patterns) != 0 || endpoint.Owner != "" || endpoint.CollisionOnly {
				return fmt.Errorf("HTTP contribution %q mixes registration and shared resolution", endpoint.Name)
			}
		} else if endpoint.Resolve == nil || len(endpoint.Patterns) == 0 {
			return fmt.Errorf("HTTP contribution %q needs Register or Patterns and Resolve", endpoint.Name)
		}
	}
	for _, endpoint := range n.TCP {
		if err := claim("TCP", endpoint.Name); err != nil {
			return err
		}
		if endpoint.Address == "" {
			return fmt.Errorf("TCP contribution %q has no address", endpoint.Name)
		}
		if endpoint.Serve == nil {
			return fmt.Errorf("TCP contribution %q has no serve function", endpoint.Name)
		}
	}
	for _, endpoint := range n.UDP {
		if err := claim("UDP", endpoint.Name); err != nil {
			return err
		}
		if endpoint.Address == "" {
			return fmt.Errorf("UDP contribution %q has no address", endpoint.Name)
		}
		if endpoint.Serve == nil {
			return fmt.Errorf("UDP contribution %q has no serve function", endpoint.Name)
		}
	}
	return nil
}
