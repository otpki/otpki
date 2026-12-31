package clientcfg

import (
	"context"
	"log/slog"

	"github.com/jackc/pgx/v5/tracelog"
)

type pgxSlogLogger struct{ logger *slog.Logger }

func (l *pgxSlogLogger) Log(ctx context.Context, level tracelog.LogLevel, msg string, data map[string]any) {
	args := make([]any, 0, len(data)*2)
	for k, v := range data {
		args = append(args, k, v)
	}
	switch level {
	case tracelog.LogLevelTrace, tracelog.LogLevelDebug:
		l.logger.DebugContext(ctx, msg, args...)
	case tracelog.LogLevelInfo:
		l.logger.InfoContext(ctx, msg, args...)
	case tracelog.LogLevelWarn:
		l.logger.WarnContext(ctx, msg, args...)
	case tracelog.LogLevelError:
		l.logger.ErrorContext(ctx, msg, args...)
	default:
		l.logger.InfoContext(ctx, msg, args...)
	}
}

func NewPGXLogger(logger *slog.Logger) tracelog.Logger {
	if logger == nil {
		return nil
	}
	return &pgxSlogLogger{logger: logger}
}
