package interceptors

import (
	"connectrpc.com/connect/v2"
	"connectrpc.com/otelconnect"
)

func TraceInterceptor() connect.ServerInterceptor {
	otelInterceptor, err := otelconnect.NewServerInterceptor()
	if err != nil {
		panic(err)
	}
	return otelInterceptor
}
