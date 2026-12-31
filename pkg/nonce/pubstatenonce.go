package nonce

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/otpki/otpki/pkg/config"
	spfystate "github.com/otpki/otpki/pkg/spfy/anchor"
)

type PubStateNonceManager struct {
	config config.Config
	store  spfystate.Store[pubStateNonceRecord]
	ttl    time.Duration
}

type pubStateNonceRecord struct {
	Nonce     string    `json:"nonce"`
	ExpiresAt time.Time `json:"expires_at"`
	Consumed  bool      `json:"consumed"`
}

// nonceRecordCodec serializes records for the typed store. an empty value
// decodes to a zero record so foreign/blank entries read as "not a nonce"
// instead of an unmarshal error, matching the byte-store semantics
type nonceRecordCodec struct{}

func (nonceRecordCodec) Marshal(r pubStateNonceRecord) ([]byte, error) {
	return json.Marshal(r)
}

func (nonceRecordCodec) Unmarshal(b []byte) (pubStateNonceRecord, error) {
	var r pubStateNonceRecord
	if len(b) == 0 {
		return r, nil
	}
	return r, json.Unmarshal(b, &r)
}

func NewPubStateNonceManager(conf config.Config, store spfystate.Store[[]byte]) *PubStateNonceManager {
	ttl := conf.StateStores.Nonce.TTL
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	return NewPubStateNonceManagerWithTTL(conf, store, ttl)
}

func NewPubStateNonceManagerWithTTL(conf config.Config, store spfystate.Store[[]byte], ttl time.Duration) *PubStateNonceManager {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	return &PubStateNonceManager{
		config: conf,
		store:  spfystate.NewCodecStore(store, nonceRecordCodec{}),
		ttl:    ttl,
	}
}

func (m *PubStateNonceManager) CreateNonce(ctx context.Context) (string, error) {
	bytes := make([]byte, 16)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}

	nonce := base64.RawURLEncoding.EncodeToString(bytes)
	return m.AddNonce(ctx, nonce)
}

func (m *PubStateNonceManager) AddNonce(ctx context.Context, nonce string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()

	if _, err := m.store.Put(ctx, m.key(nonce), m.newRecord(nonce, false), spfystate.WriteOptions{TTL: m.ttl}); err != nil {
		return "", err
	}

	return nonce, nil
}

func (m *PubStateNonceManager) CheckNonce(ctx context.Context, nonce string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()

	for range maxOptimisticRetries {
		resp, err := m.store.Get(ctx, m.key(nonce))
		if err != nil {
			if errors.Is(err, spfystate.ErrNotFound) {
				return false, nil
			}
			return false, err
		}
		record := resp.Value
		if record.Nonce == "" {
			return false, nil
		}
		if record.expired() || record.Consumed {
			return false, nil
		}

		if record.ExpiresAt.IsZero() {
			record.ExpiresAt = time.Now().Add(m.ttl)
		}
		record.Consumed = true

		remaining := time.Until(record.ExpiresAt)
		if remaining <= 0 {
			return false, nil
		}
		_, err = m.store.CompareAndSet(ctx, m.key(nonce), resp.ETag, record, spfystate.WriteOptions{TTL: remaining})
		if err == nil {
			return true, nil
		}
		if isETagMismatchErr(err) {
			continue
		}
		return false, err
	}

	return false, nil
}

func (m *PubStateNonceManager) AddUniqueNonce(ctx context.Context, nonce string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()

	for range maxOptimisticRetries {
		record := m.newRecord(nonce, false)

		_, err := m.store.Create(ctx, m.key(nonce), record, spfystate.WriteOptions{TTL: m.ttl})
		if err == nil {
			return true, nil
		}

		if !errors.Is(err, spfystate.ErrAlreadyExists) {
			return false, err
		}

		resp, err := m.store.Get(ctx, m.key(nonce))
		if err != nil {
			if errors.Is(err, spfystate.ErrNotFound) {
				continue
			}
			return false, err
		}

		current := resp.Value
		if current.Nonce == "" {
			continue
		}
		if !current.expired() && !current.Consumed {
			return false, nil
		}

		_, err = m.store.CompareAndSet(ctx, m.key(nonce), resp.ETag, record, spfystate.WriteOptions{TTL: m.ttl})
		if err == nil {
			return true, nil
		}
		if isETagMismatchErr(err) {
			continue
		}
		return false, err
	}

	return false, nil
}

func (m *PubStateNonceManager) newRecord(nonce string, consumed bool) pubStateNonceRecord {
	return pubStateNonceRecord{
		Nonce:     nonce,
		ExpiresAt: time.Now().Add(m.ttl),
		Consumed:  consumed,
	}
}

func (m *PubStateNonceManager) key(nonce string) string {
	return m.config.App.Keyspace.Key("nonces", nonce)
}

func (r pubStateNonceRecord) expired() bool {
	return !r.ExpiresAt.IsZero() && time.Now().After(r.ExpiresAt)
}

func isETagMismatchErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, spfystate.ErrETagMismatch) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "wrong last sequence") || strings.Contains(msg, "etag mismatch")
}

var _ Manager = (*PubStateNonceManager)(nil)
