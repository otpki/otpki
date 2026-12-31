package interceptors

import "connectrpc.com/connect/v2"

type serverStream struct {
	connect.ServerStream
	receive func(any) error
}

func (s serverStream) Receive(msg any) error { return s.receive(msg) }
