package local

import (
	"context"
	"errors"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki-pkg/oopsie"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/validation/certificate"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/spfy/anchor"
)

type CacheService struct {
	client   certificateauthority.Store
	cache    anchor.Store[[]byte]
	cacheTTL time.Duration
	logger   log.Logger
	keyspace config.KeyspaceConfig
}

const ServiceName = "validation_certificate"

func NewCacheService(client certificateauthority.Store, logger log.Logger, cache anchor.Store[[]byte], keyspace config.KeyspaceConfig, cacheTTL time.Duration) *CacheService {
	return &CacheService{
		client:   client,
		cache:    cache,
		cacheTTL: cacheTTL,
		logger:   logger,
		keyspace: keyspace,
	}
}

func (s *CacheService) GetCertificate(ctx context.Context, certID uuid.UUID) ([]byte, error) {
	key := s.keyspace.Key(certificate.PrefixCertByID, certID.String())
	cert, err := s.certCachePassThrough(ctx, key, func(ctx context.Context) ([]byte, error) {
		artifact, err := s.client.GetCertificateIssuer(ctx, certID)
		if err != nil {
			return nil, err
		}
		return artifact.Data, nil
	})
	if err != nil {
		return nil, err
	}
	return cert.Raw, nil
}

func (s *CacheService) certCachePassThrough(ctx context.Context, key string, certGetter func(context.Context) ([]byte, error)) (*x509.Certificate, error) {
	// a non-positive configured TTL disables the cache - every call fetches
	if s.cacheTTL <= 0 {
		cert, err := certGetter(ctx)
		if err != nil {
			return nil, err
		}
		return x509.ParseCertificate(cert)
	}
	var entry anchor.Entry[[]byte]
	var err error
	entry, err = s.cache.Get(ctx, key)
	if errors.Is(err, anchor.ErrNotFound) {
		// Cache miss, fetch from Pulsar
		cert, err := certGetter(ctx)
		if err != nil {
			return nil, err
		}
		// Set in cache, bounded by the configured cache TTL
		entry, err = s.cache.Put(ctx, key, cert, anchor.WriteOptions{TTL: s.cacheTTL})
		if err != nil {
			return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "failed to store certificate on key %s", key)
		}
	} else if err != nil {
		return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "getting certificate by %s", key)
	}
	// Parse entry
	parsed, err := x509.ParseCertificate(entry.Value)
	if err != nil {
		return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "getting certificate by %s", key)
	}
	return parsed, nil
}
