package local

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"time"

	"github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/pkg/tenancy"

	"github.com/jackc/pgx/v5"
	"github.com/otpki/otpki-pkg/cryptoenvelope"
	"github.com/otpki/otpki-pkg/oopsie"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/envcrypto"
)

const dekSizeBytes = 32 // AES-256
type cachedKey struct {
	key     []byte
	expires time.Time
}

var _ envcrypto.Service = (*Service)(nil)

type Service struct {
	store                 database.Querier
	keyEncryptionPassword string

	mu         sync.Mutex
	cachedDEKs map[tenancy.Scope]cachedKey
}

func NewService(store database.Querier, keyEncryptionPassword string) *Service {
	return &Service{store: store, keyEncryptionPassword: keyEncryptionPassword, cachedDEKs: make(map[tenancy.Scope]cachedKey)}
}

func (s *Service) EncryptWithEnvironmentToken(ctx context.Context, data []byte) ([]byte, error) {
	if len(data) == 0 {
		return data, nil
	}
	dek, err := s.getOrCreateDEK(ctx)
	if err != nil {
		return nil, err
	}
	return cryptoenvelope.EncryptWithDEK(data, dek)
}

func (s *Service) DecryptWithEnvironmentToken(ctx context.Context, encryptedVal []byte) ([]byte, error) {
	if len(encryptedVal) == 0 {
		return encryptedVal, nil
	}
	dek, err := s.getOrCreateDEK(ctx)
	if err != nil {
		return nil, err
	}
	return cryptoenvelope.DecryptWithDEK(encryptedVal, dek)
}

func (s *Service) getOrCreateDEK(ctx context.Context) ([]byte, error) {
	scope := tenancy.OrStandalone(ctx)
	s.mu.Lock()
	if cached, ok := s.cachedDEKs[scope]; ok && time.Now().Before(cached.expires) {
		key := append([]byte(nil), cached.key...)
		s.mu.Unlock()
		return key, nil
	}
	s.mu.Unlock()
	dek, err := s.loadOrCreateDEK(ctx)
	if err != nil {
		return nil, err
	}
	// a DEK created in an uncommitted transaction must never escape into the
	// process cache. on commit it can be loaded normally, on rollback it vanishes.
	if _, inTx := db.TxFromContext(ctx); inTx {
		return dek, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cachedDEKs) >= 1024 {
		for k, v := range s.cachedDEKs {
			clear(v.key)
			delete(s.cachedDEKs, k)
			break
		}
	}
	s.cachedDEKs[scope] = cachedKey{append([]byte(nil), dek...), time.Now().Add(10 * time.Minute)}
	return dek, nil
}

func (s *Service) loadOrCreateDEK(ctx context.Context) ([]byte, error) {
	secret := s.keyEncryptionPassword

	// Read path first so callers running inside a read-only transaction
	// (e.g. importer export) can use an existing DEK without attempting a write.
	wrappedDEK, err := s.store.SelectEnvCryptoWrappedDEK(ctx)
	if err == nil {
		dek, err := cryptoenvelope.UnwrapDEKWithPassword(secret, wrappedDEK)
		if err != nil {
			return nil, oopsie.In(envcrypto.ServiceName).Wrapf(ctx, err, "unwrapping envcrypto DEK")
		}
		return dek, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, oopsie.In(envcrypto.ServiceName).Wrapf(ctx, err, "selecting envcrypto wrapped DEK")
	}

	dek := make([]byte, dekSizeBytes)
	if _, err := rand.Read(dek); err != nil {
		return nil, oopsie.In(envcrypto.ServiceName).Wrapf(ctx, err, "generating envcrypto DEK")
	}
	wrapped, err := cryptoenvelope.WrapDEKWithPassword(secret, dek)
	if err != nil {
		return nil, oopsie.In(envcrypto.ServiceName).Wrapf(ctx, err, "wrapping envcrypto DEK")
	}

	canonicalWrappedDEK, err := s.store.SelectOrInsertEnvCryptoWrappedDEK(ctx, wrapped)
	if err != nil {
		return nil, oopsie.In(envcrypto.ServiceName).Wrapf(ctx, err, "select or insert envcrypto wrapped DEK")
	}
	dek, err = cryptoenvelope.UnwrapDEKWithPassword(secret, canonicalWrappedDEK)
	if err != nil {
		return nil, oopsie.In(envcrypto.ServiceName).Wrapf(ctx, err, "unwrapping envcrypto DEK")
	}
	return dek, nil
}
