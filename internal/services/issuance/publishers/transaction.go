package publishers

import "context"

type TransactionalOutbox interface {
	Put(context.Context, string, string, []byte) error
}

type (
	transactionalOutboxKey   struct{}
	transactionalOutboxValue struct{ sink TransactionalOutbox }
)

func WithTransactionalOutbox(ctx context.Context, sink TransactionalOutbox) context.Context {
	return context.WithValue(ctx, transactionalOutboxKey{}, transactionalOutboxValue{sink})
}

func TransactionalOutboxFromContext(ctx context.Context) (TransactionalOutbox, bool) {
	value, ok := ctx.Value(transactionalOutboxKey{}).(transactionalOutboxValue)
	return value.sink, ok
}
