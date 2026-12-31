package anchor

import (
	"context"
)

// CodecStore is a typed Store[T] facade over a byte store. the codec owns
// serialization so callers share one underlying backend while interacting
// with typed values. ETags, metadata, expirations, and events pass through
// unchanged, only the value is transcoded.
type CodecStore[T any] struct {
	inner Store[[]byte]
	codec Codec[T]
}

func NewCodecStore[T any](inner Store[[]byte], codec Codec[T]) *CodecStore[T] {
	return &CodecStore[T]{inner: inner, codec: codec}
}

func (s *CodecStore[T]) Get(ctx context.Context, key string) (Entry[T], error) {
	entry, err := s.inner.Get(ctx, key)
	if err != nil {
		return Entry[T]{}, err
	}
	return s.decode(entry)
}

func (s *CodecStore[T]) Put(ctx context.Context, key string, value T, opts WriteOptions) (Entry[T], error) {
	data, err := s.codec.Marshal(value)
	if err != nil {
		return Entry[T]{}, err
	}
	entry, err := s.inner.Put(ctx, key, data, opts)
	if err != nil {
		return Entry[T]{}, err
	}
	return s.decode(entry)
}

func (s *CodecStore[T]) Create(ctx context.Context, key string, value T, opts WriteOptions) (Entry[T], error) {
	data, err := s.codec.Marshal(value)
	if err != nil {
		return Entry[T]{}, err
	}
	entry, err := s.inner.Create(ctx, key, data, opts)
	if err != nil {
		return Entry[T]{}, err
	}
	return s.decode(entry)
}

func (s *CodecStore[T]) CompareAndSet(ctx context.Context, key string, expected ETag, value T, opts WriteOptions) (Entry[T], error) {
	data, err := s.codec.Marshal(value)
	if err != nil {
		return Entry[T]{}, err
	}
	entry, err := s.inner.CompareAndSet(ctx, key, expected, data, opts)
	if err != nil {
		return Entry[T]{}, err
	}
	return s.decode(entry)
}

func (s *CodecStore[T]) AppendMetadata(ctx context.Context, key string, metadata Metadata) (Entry[T], error) {
	entry, err := s.inner.AppendMetadata(ctx, key, metadata)
	if err != nil {
		return Entry[T]{}, err
	}
	return s.decode(entry)
}

func (s *CodecStore[T]) Delete(ctx context.Context, key string) error {
	return s.inner.Delete(ctx, key)
}

func (s *CodecStore[T]) Consume(ctx context.Context, key string) (Entry[T], error) {
	entry, err := s.inner.Consume(ctx, key)
	if err != nil {
		return Entry[T]{}, err
	}
	return s.decode(entry)
}

func (s *CodecStore[T]) Query(ctx context.Context, query Query) (QueryResult[T], error) {
	res, err := s.inner.Query(ctx, query)
	if err != nil {
		return QueryResult[T]{}, err
	}
	entries := make([]Entry[T], 0, len(res.Entries))
	for _, raw := range res.Entries {
		entry, err := s.decode(raw)
		if err != nil {
			return QueryResult[T]{}, err
		}
		entries = append(entries, entry)
	}
	return QueryResult[T]{Entries: entries, NextCursor: res.NextCursor}, nil
}

func (s *CodecStore[T]) Watch(ctx context.Context, opts WatchOptions) (<-chan Event[T], error) {
	in, err := s.inner.Watch(ctx, opts)
	if err != nil {
		return nil, err
	}
	out := make(chan Event[T], 64)
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-in:
				if !ok {
					return
				}
				decoded, ok := s.decodeEvent(ev)
				if !ok {
					continue
				}
				select {
				case out <- decoded:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

func (s *CodecStore[T]) Batch(ctx context.Context, ops []Operation[T]) ([]Entry[T], error) {
	storedOps := make([]Operation[[]byte], 0, len(ops))
	for _, op := range ops {
		var value []byte
		switch op.Type {
		case OpPut, OpCreate, OpCompareAndSet:
			encoded, err := s.codec.Marshal(op.Value)
			if err != nil {
				return nil, err
			}
			value = encoded
		}
		storedOps = append(storedOps, Operation[[]byte]{
			Type:     op.Type,
			Key:      op.Key,
			Value:    value,
			Expected: op.Expected,
			Options:  op.Options,
			Metadata: op.Metadata,
		})
	}
	storedEntries, err := s.inner.Batch(ctx, storedOps)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry[T], 0, len(storedEntries))
	for _, raw := range storedEntries {
		entry, err := s.decode(raw)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func (s *CodecStore[T]) decode(raw Entry[[]byte]) (Entry[T], error) {
	value, err := s.codec.Unmarshal(raw.Value)
	if err != nil {
		return Entry[T]{}, err
	}
	return Entry[T]{Key: raw.Key, Value: value, ETag: raw.ETag, Metadata: raw.Metadata, ExpiresAt: raw.ExpiresAt}, nil
}

func (s *CodecStore[T]) decodeEvent(ev Event[[]byte]) (Event[T], bool) {
	var entry *Entry[T]
	if ev.Entry != nil {
		decoded, err := s.decode(*ev.Entry)
		if err != nil {
			return Event[T]{}, false
		}
		entry = &decoded
	}
	return Event[T]{Type: ev.Type, Key: ev.Key, Entry: entry, At: ev.At}, true
}

var _ Store[struct{}] = (*CodecStore[struct{}])(nil)
