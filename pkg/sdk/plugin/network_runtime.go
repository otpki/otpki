package plugin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
)

// NetworkRuntime owns TCP listeners and UDP packet sockets contributed by
// compile-time protocol plugins. HTTP and ConnectRPC endpoints are mounted on
// the application's shared HTTP server and therefore do not need this runtime.
type NetworkRuntime struct {
	ctx context.Context //nolint:containedctx // Companion.Start has no context parameter; retain the supplied runtime context for protocol listeners and handlers.
	tcp []TCP
	udp []UDP

	mu          sync.Mutex
	started     bool
	stopping    bool
	cancel      context.CancelFunc
	listeners   []net.Listener
	packetConns []net.PacketConn
}

//nolint:contextcheck // Only a nil input uses Background; every supplied context is retained unchanged.
func NewNetworkRuntime(ctx context.Context, network Network) (*NetworkRuntime, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := network.Validate(); err != nil {
		return nil, err
	}
	return &NetworkRuntime{
		ctx: ctx,
		tcp: append([]TCP(nil), network.TCP...),
		udp: append([]UDP(nil), network.UDP...),
	}, nil
}

func (r *NetworkRuntime) HasEndpoints() bool {
	return r != nil && (len(r.tcp) != 0 || len(r.udp) != 0)
}

// Start binds every configured socket before launching any Serve function. It
// then blocks until a server exits. A bind or Serve failure stops the remaining
// endpoints and is returned to the main application server.
func (r *NetworkRuntime) Start() error {
	if r == nil {
		return fmt.Errorf("protocol network runtime is nil")
	}

	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return fmt.Errorf("protocol network runtime already started")
	}
	r.started = true
	ctx, cancel := context.WithCancel(r.ctx)
	r.cancel = cancel
	r.mu.Unlock()

	type tcpServer struct {
		endpoint TCP
		listener net.Listener
	}
	type udpServer struct {
		endpoint UDP
		conn     net.PacketConn
	}

	tcpServers := make([]tcpServer, 0, len(r.tcp))
	udpServers := make([]udpServer, 0, len(r.udp))

	for _, endpoint := range r.tcp {
		network := endpoint.Network
		if network == "" {
			network = "tcp"
		}
		listener, err := endpoint.ListenConfig.Listen(ctx, network, endpoint.Address)
		if err != nil {
			_ = r.Stop()
			return fmt.Errorf("listen for TCP contribution %q on %s: %w", endpoint.Name, endpoint.Address, err)
		}
		r.mu.Lock()
		r.listeners = append(r.listeners, listener)
		r.mu.Unlock()
		tcpServers = append(tcpServers, tcpServer{endpoint: endpoint, listener: listener})
	}

	for _, endpoint := range r.udp {
		network := endpoint.Network
		if network == "" {
			network = "udp"
		}
		conn, err := endpoint.ListenConfig.ListenPacket(ctx, network, endpoint.Address)
		if err != nil {
			_ = r.Stop()
			return fmt.Errorf("listen for UDP contribution %q on %s: %w", endpoint.Name, endpoint.Address, err)
		}
		r.mu.Lock()
		r.packetConns = append(r.packetConns, conn)
		r.mu.Unlock()
		udpServers = append(udpServers, udpServer{endpoint: endpoint, conn: conn})
	}

	serverCount := len(tcpServers) + len(udpServers)
	if serverCount == 0 {
		return fmt.Errorf("protocol network runtime has no TCP or UDP endpoints")
	}

	errCh := make(chan error, serverCount)
	for _, server := range tcpServers {
		go func() {
			err := server.endpoint.Serve(ctx, server.listener)
			errCh <- r.normalizeServeResult("TCP", server.endpoint.Name, err)
		}()
	}
	for _, server := range udpServers {
		go func() {
			err := server.endpoint.Serve(ctx, server.conn)
			errCh <- r.normalizeServeResult("UDP", server.endpoint.Name, err)
		}()
	}

	err := <-errCh
	stopErr := r.Stop()
	return errors.Join(err, stopErr)
}

func (r *NetworkRuntime) normalizeServeResult(kind, name string, err error) error {
	if r.isStopping() {
		return nil
	}
	if err == nil {
		return fmt.Errorf("%s contribution %q stopped unexpectedly", kind, name)
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
		return nil
	}
	return fmt.Errorf("%s contribution %q failed: %w", kind, name, err)
}

func (r *NetworkRuntime) isStopping() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopping
}

// Stop cancels all Serve contexts and closes every listener/socket. It is safe
// to call more than once.
func (r *NetworkRuntime) Stop() error {
	if r == nil {
		return nil
	}

	r.mu.Lock()
	if r.stopping {
		r.mu.Unlock()
		return nil
	}
	r.stopping = true
	cancel := r.cancel
	listeners := append([]net.Listener(nil), r.listeners...)
	packetConns := append([]net.PacketConn(nil), r.packetConns...)
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	var result error
	for _, listener := range listeners {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			result = errors.Join(result, err)
		}
	}
	for _, conn := range packetConns {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			result = errors.Join(result, err)
		}
	}
	return result
}
