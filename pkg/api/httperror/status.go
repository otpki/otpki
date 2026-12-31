package httperror

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
	"github.com/samber/oops"
)

func Status(err error) int {
	if err == nil {
		return 0
	}
	var statusError interface{ HTTPStatus() int }
	if errors.As(err, &statusError) {
		if status := statusError.HTTPStatus(); status >= 400 && status <= 599 {
			return status
		}
	}
	if local, ok := oops.AsOops(err); ok {
		for _, layer := range local.Layers() {
			if status, parseErr := strconv.Atoi(fmt.Sprint(layer.Code)); parseErr == nil && status >= 400 && status <= 599 {
				return status
			}
		}
	}
	if status, parseErr := strconv.Atoi(oopsie.FromError(err).Code()); parseErr == nil && status >= 400 && status <= 599 {
		return status
	}
	return rpcStatus(err)
}

func rpcStatus(err error) int {
	switch oopsie.ConnectCodeOf(err) {
	case connect.CodeInvalidArgument, connect.CodeOutOfRange:
		return http.StatusBadRequest
	case connect.CodeUnauthenticated:
		return http.StatusUnauthorized
	case connect.CodePermissionDenied:
		return http.StatusForbidden
	case connect.CodeNotFound:
		return http.StatusNotFound
	case connect.CodeAlreadyExists, connect.CodeAborted:
		return http.StatusConflict
	case connect.CodeFailedPrecondition:
		return http.StatusPreconditionFailed
	case connect.CodeResourceExhausted:
		return http.StatusTooManyRequests
	case connect.CodeCanceled:
		return http.StatusRequestTimeout
	case connect.CodeUnimplemented:
		return http.StatusNotImplemented
	case connect.CodeUnavailable:
		return http.StatusServiceUnavailable
	case connect.CodeDeadlineExceeded:
		return http.StatusGatewayTimeout
	default:
		return http.StatusInternalServerError
	}
}
