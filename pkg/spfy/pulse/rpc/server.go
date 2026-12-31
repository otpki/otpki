package rpc

import (
	"context"
	"sync"

	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki/pkg/spfy/pulse"
	"github.com/samber/oops"
	"google.golang.org/protobuf/proto"
)

type Server struct {
	backend     pulse.Backend
	serviceName string
	reliability pulse.Reliability

	mu   sync.Mutex
	subs []pulse.Subscription
}

type ServerOption func(*Server)

func WithServerReliability(r pulse.Reliability) ServerOption {
	return func(s *Server) { s.reliability = r }
}

func NewServer(backend pulse.Backend, serviceName string, opts ...ServerOption) *Server {
	s := &Server{backend: backend, serviceName: serviceName}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Server) Handle(ctx context.Context, method string, handler pulse.RequestHandler) error {
	if s == nil || s.backend == nil {
		return pulse.ErrClosed
	}
	m := Method{Service: s.serviceName, Name: method}
	sub, err := s.backend.Handle(ctx, m.Subject(), handler, pulse.SubscribeOptions{
		Delivery:    pulse.WorkQueue,
		Group:       m.Group(),
		Reliability: s.reliability,
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.subs = append(s.subs, sub)
	s.mu.Unlock()
	return nil
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	subs := append([]pulse.Subscription(nil), s.subs...)
	s.subs = nil
	s.mu.Unlock()
	var errs []error
	for _, sub := range subs {
		if err := sub.Close(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return oops.Join(errs...)
}

func UnaryHandler[Req any, Resp any](
	newReq func() *Req,
	handler func(context.Context, *Req) (*Resp, error),
) pulse.RequestHandler {
	// Dispatch through Server.Call so handlers see server-side CallInfo, just as
	// they do over the HTTP and in-process transports.
	server := connect.NewServer()
	const procedure = "/pulse/Unary"
	server.Register(connect.Method{
		Spec: connect.Spec{Procedure: procedure, StreamType: connect.StreamTypeUnary},
		Handler: func(ctx context.Context, _ connect.Spec, stream connect.ServerStream) error {
			req := newReq()
			if err := stream.Receive(req); err != nil {
				return err
			}
			res, err := handler(ctx, req)
			if err != nil {
				return err
			}
			if res == nil {
				return connect.NewError(connect.CodeInternal, "nil response")
			}
			return stream.Send(res)
		},
	})
	return func(ctx context.Context, msg pulse.Message) (pulse.Message, error) {
		info := &connect.CallInfo{Protocol: "pulse"}
		copyHeaderToConnect(msg.Header, info.RequestHeader())
		stream := &unaryStream{request: msg.Data}
		if err := server.Call(ctx, procedure, info, stream); err != nil {
			return ErrorMessage(err), nil
		}
		return pulse.Message{Header: headerFromConnect(info.ResponseHeader()), Data: stream.response}, nil
	}
}

type unaryStream struct {
	request  []byte
	response []byte
}

func (s *unaryStream) Receive(msg any) error {
	message, ok := msg.(proto.Message)
	if !ok {
		return oops.New("pulse rpc: request type does not implement proto.Message")
	}
	return proto.Unmarshal(s.request, message)
}

func (*unaryStream) SendHeaders() error { return nil }

func (s *unaryStream) Send(msg any) error {
	message, ok := msg.(proto.Message)
	if !ok {
		return oops.New("pulse rpc: response type does not implement proto.Message")
	}
	data, err := proto.Marshal(message)
	s.response = data
	return err
}
