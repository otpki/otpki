package http

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/pkg/config"
	"github.com/rs/zerolog/hlog"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

type Companion interface {
	Start() error
	Stop() error
}

type Server struct {
	log        log.Logger
	http       *http.Server
	companions []Companion
}

func NewServer(
	conf config.Config,
	logger log.Logger,
	router http.Handler,
) *Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)

	handler := otelhttp.NewHandler(router, "/")
	handler = GetHTTPLogger(logger, "http")(handler)

	return &Server{
		log: logger,
		http: &http.Server{
			Addr:              conf.Server.HTTPListener,
			Handler:           handler,
			Protocols:         protocols,
			ErrorLog:          log.NewStdErrorLogAdapter(logger, "http-server"),
			ReadHeaderTimeout: 10 * time.Second,
		},
	}
}

func (s *Server) WithCompanions(servers ...Companion) *Server {
	for _, server := range servers {
		if server != nil {
			s.companions = append(s.companions, server)
		}
	}
	return s
}

func (s *Server) Start(ctx context.Context) error {
	errs := make(chan error, 1+len(s.companions))

	go func() {
		s.log.Info().Msgf("Starting http server on %s", s.http.Addr)
		err := s.http.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errs <- err
	}()

	for _, companion := range s.companions {
		go func() {
			if err := companion.Start(); err != nil {
				errs <- err
			}
		}()
	}

	var serveErr error
	select {
	case serveErr = <-errs:
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return errors.Join(serveErr, s.Stop(shutdownCtx))
}

func (s *Server) Stop(ctx context.Context) error {
	var errs []error

	if err := s.http.Shutdown(ctx); err != nil {
		errs = append(errs, fmt.Errorf("shutdown HTTP: %w", err))
	}

	for _, companion := range s.companions {
		if err := companion.Stop(); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

func GetHTTPLogger(logger log.Logger, tag string) func(http.Handler) http.Handler {
	zl := log.GetZerologLogger(logger.With().Str("server", tag).Logger())
	if zl == nil {
		return func(next http.Handler) http.Handler { return next }
	}

	return func(next http.Handler) http.Handler {
		middlewares := []func(http.Handler) http.Handler{
			hlog.NewHandler(*zl),
			hlog.AccessHandler(logAccess),
			hlog.RemoteAddrHandler("ip"),
			hlog.UserAgentHandler("user_agent"),
			hlog.RefererHandler("referer"),
			hlog.RequestIDHandler("req_id", "Request-Id"),
		}

		for _, middleware := range slices.Backward(middlewares) {
			next = middleware(next)
		}
		return next
	}
}

func logAccess(r *http.Request, status, size int, duration time.Duration) {
	logger := hlog.FromRequest(r)

	event := logger.Trace()
	switch {
	case status >= 400:
		event = logger.Error()
	case status >= 300:
		event = logger.Warn()
	}

	event.
		Str("method", r.Method).
		Ctx(r.Context()).
		Stringer("url", r.URL).
		Int("status", status).
		Int("size", size).
		Dur("duration", duration).
		Msgf("%d %s", status, http.StatusText(status))
}
