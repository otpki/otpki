package router

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"strings"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"connectrpc.com/grpcreflect/v2"
	"connectrpc.com/vanguard"
	"github.com/otpki/otpki-pkg/healthcheck"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki-pkg/spa"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"google.golang.org/grpc/health/grpc_health_v1"
)

func CreateBaseRouter(serviceNames []string, healthServer *healthcheck.HealthServer) *http.ServeMux {
	router := http.NewServeMux()
	healthServer.RegisterServices(serviceNames...)
	server := connect.NewServer()
	healthServer.Register(server)
	grpcreflect.Register(server, grpcreflect.WithNamer(grpcreflect.NamerFunc(func() []string { return serviceNames })))
	connecthttp.Mount(router, server)
	router.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		response, err := healthServer.Check(r.Context(), &grpc_health_v1.HealthCheckRequest{Service: r.URL.Query().Get("service")})
		if err != nil || response.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"SERVING"}`))
	})
	return router
}

// RegisterSPA registers a SPA on a ServeMux. frontendFS contains the SPA files.
// spaPrefix is the path prefix used to match the UI routes ("/ui"). spaEntrypoint is the first site to serve (index.html, 200.html, etc.)
func RegisterSPA(router *http.ServeMux, logger log.Logger, frontendFS fs.FS, spaPrefix string, spaEntrypoint string, registerRedirect bool) {
	if spaPrefix == "" {
		spaPrefix = "/"
	}
	if spaEntrypoint == "" {
		// default to vite/sveltekit recommended default
		spaEntrypoint = "200.html"
	}

	handler, err := spa.Handler(frontendFS, spaPrefix, spaEntrypoint) // load handler before registering
	if err != nil {
		if logger != nil {
			logger.Warn().Err(err).Msg("Failed to load frontend files")
		}
		return
	}
	router.Handle(spaPrefix, handler)
	if !strings.HasSuffix(spaPrefix, "/") {
		router.Handle(spaPrefix+"/", handler)
	}
	// automatically route to the spaPrefix ("/ui")
	if registerRedirect && spaPrefix != "/" {
		router.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, spaPrefix, http.StatusMovedPermanently)
		})
	}
}

func RegisterHandlers(router *http.ServeMux, registry *reg.ServiceRegistry) error {
	restServer := connect.NewServer()
	services := registry.GetAllServices()
	for _, name := range registry.GetAllServiceNames() {
		service := services[name]
		connecthttp.Mount(router, service.Server, connecthttp.WithReadMaxBytes(0))
		for spec := range service.Server.Specs() {
			// vanguard supports streaming REST only for google.api.HttpBody streams
			// the importer uses protobuf streams served by connecthttp above
			if spec.StreamType != connect.StreamTypeUnary {
				continue
			}
			restServer.Register(connect.Method{Spec: spec, Handler: func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
				info, _ := connect.CallInfoForServerContext(ctx)
				if state, ok := ctx.Value(patchMaskKey{}).(*patchMaskState); ok {
					stream = patchMaskStream{ServerStream: stream, state: state}
				}
				return service.Server.Call(ctx, spec.Procedure, info, stream)
			}})
		}
		if service.RegisterHTTP != nil {
			service.RegisterHTTP(router, service.Server)
		}
	}
	restMux := http.NewServeMux()
	if err := vanguard.Mount(restMux, restServer, vanguard.WithMaxReadBytes(0), vanguard.WithCodec(newPatchJSONCodec)); err != nil {
		return fmt.Errorf("mount REST services: %w", err)
	}
	router.Handle("/", withPatchMask(restMux))
	return nil
}
