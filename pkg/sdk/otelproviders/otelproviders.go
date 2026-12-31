package otelproviders

import (
	"context"
	"crypto/tls"
	"strings"
	"time"

	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/outboundtls"
	"github.com/samber/do/v2"
	"go.opentelemetry.io/contrib/instrumentation/host"
	"go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/log"
	logNoop "go.opentelemetry.io/otel/log/noop"
	"go.opentelemetry.io/otel/metric"
	metricNoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	logSdk "go.opentelemetry.io/otel/sdk/log"
	metricSdk "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	traceSdk "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.40.0"
	"go.opentelemetry.io/otel/trace"
	traceNoop "go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc/credentials"
)

var Package = do.Package(
	do.Lazy(newResource),
	do.Lazy(newPropagator),
	do.Lazy(newTracerProvider),
	do.Lazy(newMeterProvider),
	do.Lazy(newLoggerProvider),
	RegisterGlobals,
)

// Invokes all otel dependencies for the side-effect of registering to global otel package
func RegisterGlobals(i do.Injector) {
	_ = do.MustInvoke[propagation.TextMapPropagator](i)
	_ = do.MustInvoke[trace.TracerProvider](i)
	_ = do.MustInvoke[metric.MeterProvider](i)
	_ = do.MustInvoke[log.LoggerProvider](i)
}

func RegisterMetrics(i do.Injector) {
	conf := do.MustInvoke[config.Config](i)
	if !conf.OTEL.Enabled {
		return
	}
	if err := host.Start(host.WithMeterProvider(otel.GetMeterProvider())); err != nil {
		panic(err)
	}
	if err := runtime.Start(runtime.WithMinimumRefreshInterval(time.Second * 10)); err != nil {
		panic(err)
	}
}

func newResource(i do.Injector) (*resource.Resource, error) {
	ctx := do.MustInvoke[context.Context](i)
	conf := do.MustInvoke[config.Config](i)
	// TODO: could be improved, taking advantage of default for attributes that are
	// independent of config
	attrs := resource.Default().Attributes()
	for i, v := range attrs {
		switch v.Key {
		case semconv.ServiceNameKey:
			attrs[i] = semconv.ServiceName(conf.OTEL.ServiceName)
		case semconv.ServiceVersionKey:
			attrs[i] = semconv.ServiceVersion(conf.OTEL.ServiceVersion)
		}
	}
	return resource.New(ctx, resource.WithAttributes(attrs...))
}

func newPropagator(_ do.Injector) (propagation.TextMapPropagator, error) {
	propagator := propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	)
	otel.SetTextMapPropagator(propagator)
	return propagator, nil
}

func newTracerProvider(i do.Injector) (trace.TracerProvider, error) {
	conf := do.MustInvoke[config.Config](i)
	if !conf.OTEL.Enabled {
		provider := traceNoop.NewTracerProvider()
		otel.SetTracerProvider(provider)
		return provider, nil
	}

	ctx := do.MustInvoke[context.Context](i)
	res := do.MustInvoke[*resource.Resource](i)

	var (
		traceExporter traceSdk.SpanExporter
		err           error
	)

	collectorTLS := collectorTLSConfig(do.MustInvoke[*outboundtls.Policy](i), conf.OTEL.CollectorAddress)
	switch conf.OTEL.CollectorMode {
	case config.CollectorModeHTTP:
		transport := otlptracehttp.WithInsecure()
		if collectorTLS != nil {
			transport = otlptracehttp.WithTLSClientConfig(collectorTLS)
		}
		httpExporter, httpErr := otlptracehttp.New(
			ctx,
			transport,
			otlptracehttp.WithEndpointURL(conf.OTEL.CollectorAddress),
		)
		if httpErr != nil {
			return nil, httpErr
		}
		tracerProvider := traceSdk.NewTracerProvider(
			traceSdk.WithResource(res),
			traceSdk.WithBatcher(httpExporter,
				traceSdk.WithBatchTimeout(time.Second*5)),
		)
		otel.SetTracerProvider(tracerProvider)
		return tracerProvider, nil
	default:
		transport := otlptracegrpc.WithInsecure()
		if collectorTLS != nil {
			transport = otlptracegrpc.WithTLSCredentials(credentials.NewTLS(collectorTLS))
		}
		traceExporter, err = otlptracegrpc.New(
			ctx,
			transport,
			otlptracegrpc.WithEndpoint(strings.TrimPrefix(strings.TrimPrefix(conf.OTEL.CollectorAddress, "http://"), "https://")),
		)
	}
	if err != nil {
		return nil, err
	}
	tracerProvider := traceSdk.NewTracerProvider(
		traceSdk.WithResource(res),
		traceSdk.WithBatcher(traceExporter,
			traceSdk.WithBatchTimeout(time.Second*5)),
	)
	otel.SetTracerProvider(tracerProvider)
	return tracerProvider, nil
}

func newMeterProvider(i do.Injector) (metric.MeterProvider, error) {
	conf := do.MustInvoke[config.Config](i)
	if !conf.OTEL.Enabled {
		provider := metricNoop.NewMeterProvider()
		otel.SetMeterProvider(provider)
		return provider, nil
	}

	ctx := do.MustInvoke[context.Context](i)
	res := do.MustInvoke[*resource.Resource](i)

	var (
		metricExporter metricSdk.Exporter
		err            error
	)

	collectorTLS := collectorTLSConfig(do.MustInvoke[*outboundtls.Policy](i), conf.OTEL.CollectorAddress)
	switch conf.OTEL.CollectorMode {
	case config.CollectorModeHTTP:
		transport := otlpmetrichttp.WithInsecure()
		if collectorTLS != nil {
			transport = otlpmetrichttp.WithTLSClientConfig(collectorTLS)
		}
		metricExporter, err = otlpmetrichttp.New(
			ctx,
			transport,
			otlpmetrichttp.WithEndpointURL(conf.OTEL.CollectorAddress),
		)
		if err != nil {
			return nil, err
		}
	default:
		transport := otlpmetricgrpc.WithInsecure()
		if collectorTLS != nil {
			transport = otlpmetricgrpc.WithTLSCredentials(credentials.NewTLS(collectorTLS))
		}
		metricExporter, err = otlpmetricgrpc.New(
			ctx,
			transport,
			otlpmetricgrpc.WithEndpoint(strings.TrimPrefix(strings.TrimPrefix(conf.OTEL.CollectorAddress, "http://"), "https://")),
		)
		if err != nil {
			return nil, err
		}
	}

	meterProvider := metricSdk.NewMeterProvider(
		metricSdk.WithResource(res),
		metricSdk.WithReader(metricSdk.NewPeriodicReader(metricExporter,
			metricSdk.WithInterval(15*time.Second),
			metricSdk.WithProducer(runtime.NewProducer()),
		)),
	)
	otel.SetMeterProvider(meterProvider)
	return meterProvider, nil
}

func newLoggerProvider(i do.Injector) (log.LoggerProvider, error) {
	conf := do.MustInvoke[config.Config](i)
	if !conf.OTEL.Enabled {
		provider := logNoop.NewLoggerProvider()
		otel.SetLoggerProvider(provider)
		return provider, nil
	}

	ctx := do.MustInvoke[context.Context](i)
	res := do.MustInvoke[*resource.Resource](i)

	var (
		logExporter logSdk.Exporter
		err         error
	)

	collectorTLS := collectorTLSConfig(do.MustInvoke[*outboundtls.Policy](i), conf.OTEL.CollectorAddress)
	switch conf.OTEL.CollectorMode {
	case config.CollectorModeHTTP:
		transport := otlploghttp.WithInsecure()
		if collectorTLS != nil {
			transport = otlploghttp.WithTLSClientConfig(collectorTLS)
		}
		logExporter, err = otlploghttp.New(
			ctx,
			transport,
			otlploghttp.WithEndpointURL(conf.OTEL.CollectorAddress),
		)
	default:
		transport := otlploggrpc.WithInsecure()
		if collectorTLS != nil {
			transport = otlploggrpc.WithTLSCredentials(credentials.NewTLS(collectorTLS))
		}
		logExporter, err = otlploggrpc.New(
			ctx,
			transport,
			otlploggrpc.WithEndpoint(strings.TrimPrefix(strings.TrimPrefix(conf.OTEL.CollectorAddress, "http://"), "https://")),
		)
	}
	if err != nil {
		return nil, err
	}

	loggerProvider := logSdk.NewLoggerProvider(
		logSdk.WithResource(res),
		logSdk.WithProcessor(logSdk.NewBatchProcessor(logExporter)),
	)
	otel.SetLoggerProvider(loggerProvider)
	return loggerProvider, nil
}

// Only HTTPS endpoints select TLS. An unqualified collector address keeps its
// existing plaintext behavior, as does a SaaS exporter without this policy.
func collectorTLSConfig(policy *outboundtls.Policy, address string) *tls.Config {
	if !strings.HasPrefix(address, "https://") {
		return nil
	}
	return policy.TLSConfig(nil)
}
