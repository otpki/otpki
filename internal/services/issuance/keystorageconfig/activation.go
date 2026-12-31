package keystorageconfig

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/oopsie"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/spfy/anchor"
)

const (
	activationKeyPrefix         = "ksc/activation"
	deactivationIntentKeyPrefix = "ksc/deactivation-intent"
	activationCodeCryptoContext = "activation state activation code"
)

// Holds activation codes and deactivation intents for key storage configs
type ActivationStore struct {
	store        anchor.Store[[]byte]
	envCryptoSvc envcrypto.Service     // for encrypting activation codes at rest
	keyspace     config.KeyspaceConfig // cache namespace
	// deactivationTTL bounds the "keep deactivated" marker. a permanent
	// administrative record by default (never expire). expiry would
	// silently re-enable activation. an explicit positive TTL bounds it
	// deliberately
	deactivationTTL time.Duration
}

// deactivationTTL bounds the deactivation-intent marker. a non-positive
// value means never expire - the marker is a permanent administrative
// record and expiry would silently re-enable activation
func NewActivationStore(store anchor.Store[[]byte], envCryptoSvc envcrypto.Service, keyspace config.KeyspaceConfig, deactivationTTL time.Duration) *ActivationStore {
	return &ActivationStore{store: store, envCryptoSvc: envCryptoSvc, keyspace: keyspace, deactivationTTL: deactivationTTL}
}

func (s *ActivationStore) activationKey(id uuid.UUID) string {
	return s.keyspace.Key(activationKeyPrefix, id.String())
}

func (s *ActivationStore) deactivationIntentKey(id uuid.UUID) string {
	return s.keyspace.Key(deactivationIntentKeyPrefix, id.String())
}

// Store encrypted activation code as the activation state of the config + optional ttl set
func (s *ActivationStore) Put(ctx context.Context, id uuid.UUID, activationCode string, ttl time.Duration) error {
	ciphertext, err := envcrypto.EncryptBytes(ctx, []byte(activationCode), s.envCryptoSvc, activationCodeCryptoContext)
	if err != nil {
		return err
	}
	if _, err := s.store.Put(ctx, s.activationKey(id), ciphertext, anchor.WriteOptions{TTL: ttl}); err != nil {
		return oopsie.In(ServiceName).Wrapf(ctx, err, "storing activation for key storage config %s", id)
	}
	return nil
}

// Return state of activation and activation code if there is one
func (s *ActivationStore) Get(ctx context.Context, id uuid.UUID) (string, bool, error) {
	entry, err := s.store.Get(ctx, s.activationKey(id))
	if err != nil {
		if errors.Is(err, anchor.ErrNotFound) {
			return "", false, nil
		}
		return "", false, oopsie.In(ServiceName).Wrapf(ctx, err, "getting activation for key storage config %s", id)
	}
	plaintext, err := envcrypto.DecryptBytes(ctx, entry.Value, s.envCryptoSvc, activationCodeCryptoContext)
	if err != nil {
		return "", false, err
	}
	return string(plaintext), true, nil
}

// Get map of all key store cfg activation states
func (s *ActivationStore) ActivatedIDs(ctx context.Context) (map[uuid.UUID]bool, error) {
	prefix := s.keyspace.Key(activationKeyPrefix) + "/"
	ids := make(map[uuid.UUID]bool)
	query := anchor.Query{Prefix: prefix}
	for {
		result, err := s.store.Query(ctx, query)
		if err != nil {
			return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "querying key storage config activations")
		}
		for _, entry := range result.Entries {
			if id, err := uuid.Parse(strings.TrimPrefix(entry.Key, prefix)); err == nil {
				ids[id] = true
			}
		}
		if result.NextCursor == "" {
			return ids, nil
		}
		query.Cursor = result.NextCursor
	}
}

// Idempotent delete of activation state
func (s *ActivationStore) Delete(ctx context.Context, id uuid.UUID) error {
	if err := s.store.Delete(ctx, s.activationKey(id)); err != nil && !errors.Is(err, anchor.ErrNotFound) {
		return oopsie.In(ServiceName).Wrapf(ctx, err, "deleting activation for key storage config %s", id)
	}
	return nil
}

// Write intent to deactivate then delete activation state
func (s *ActivationStore) Deactivate(ctx context.Context, id uuid.UUID) error {
	if _, err := s.store.Put(ctx, s.deactivationIntentKey(id), nil, anchor.WriteOptions{TTL: s.deactivationTTL}); err != nil {
		return oopsie.In(ServiceName).Wrapf(ctx, err, "storing deactivation intent for key storage config %s", id)
	}
	return s.Delete(ctx, id)
}

func (s *ActivationStore) HasDeactivationIntent(ctx context.Context, id uuid.UUID) (bool, error) {
	if _, err := s.store.Get(ctx, s.deactivationIntentKey(id)); err != nil {
		if errors.Is(err, anchor.ErrNotFound) {
			return false, nil
		}
		return false, oopsie.In(ServiceName).Wrapf(ctx, err, "getting deactivation intent for key storage config %s", id)
	}
	return true, nil
}

// Idempotent removal of deactivation intent set by user override
func (s *ActivationStore) ClearDeactivationIntent(ctx context.Context, id uuid.UUID) error {
	if err := s.store.Delete(ctx, s.deactivationIntentKey(id)); err != nil && !errors.Is(err, anchor.ErrNotFound) {
		return oopsie.In(ServiceName).Wrapf(ctx, err, "clearing deactivation intent for key storage config %s", id)
	}
	return nil
}
