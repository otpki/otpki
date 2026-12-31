package rpc

import (
	"context"
	"slices"

	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki/pkg/spfy/pulse"
)

func headerFromConnect(src *connect.Header) pulse.Header {
	out := make(pulse.Header, src.Len())
	for key, values := range src.All() {
		out[key] = slices.Clone(values)
	}
	return out
}

func copyHeaderToConnect(src pulse.Header, dst *connect.Header) {
	for key, values := range src {
		dst.SetValues(key, slices.Clone(values))
	}
}

func RequestHeaders(ctx context.Context) pulse.Header {
	if info, ok := connect.CallInfoForClientContext(ctx); ok {
		return headerFromConnect(info.RequestHeader())
	}
	return nil
}

func SetResponseHeaders(ctx context.Context, headers pulse.Header) {
	if info, ok := connect.CallInfoForClientContext(ctx); ok {
		copyHeaderToConnect(headers, info.ResponseHeader())
	}
}
