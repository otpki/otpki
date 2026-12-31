package asynqwrap

import "context"

type spfyRecurringStateStore struct{ broker *spfyBroker }

func (s *spfyRecurringStateStore) Get(ctx context.Context, key string) (string, bool, error) {
	data, _, ok, err := s.broker.getState(ctx, s.broker.recurringKey(key))
	if err != nil || !ok {
		return "", false, err
	}
	doc, err := decodeSpfyRecurringDoc(data)
	if err != nil {
		return "", false, err
	}
	if doc == nil || doc.Version == "" {
		return "", false, nil
	}
	return doc.Version, true, nil
}

func (s *spfyRecurringStateStore) Delete(ctx context.Context, key string) error {
	return s.broker.deleteStateKey(ctx, s.broker.recurringKey(key), nil)
}

func (s *spfyRecurringStateStore) CompareAndSwap(ctx context.Context, key, old, next string) (bool, error) {
	stateKey := s.broker.recurringKey(key)
	data, etag, exists, err := s.broker.getState(ctx, stateKey)
	if err != nil {
		return false, err
	}
	current := ""
	if exists {
		doc, err := decodeSpfyRecurringDoc(data)
		if err != nil {
			return false, err
		}
		if doc != nil {
			current = doc.Version
		}
	}
	if current != old {
		return false, nil
	}
	doc := &spfyRecurringDoc{Kind: spfyKindRecurring, Key: key, Version: next, UpdatedAt: s.broker.now()}
	// the etag prevents overwriting a change made after our read
	err = s.broker.applyStateOperation(ctx, spfySetRequest(stateKey, doc, etag, !exists, s.broker.stateMetadata(0)))
	if isETagConflict(err) {
		return false, nil
	}
	return err == nil, err
}
