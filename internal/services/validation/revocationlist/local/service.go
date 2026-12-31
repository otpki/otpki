package local

import (
	"context"
	"errors"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki-pkg/oopsie"
	revocation_listv1 "github.com/otpki/otpki/gen/otpki/public/validation/revocation_list/v1"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/validation/revocationlist"
	"github.com/otpki/otpki/pkg/aia"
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

const ServiceName = "validation_revocationlist"

func NewCacheService(client certificateauthority.Store, logger log.Logger, cache anchor.Store[[]byte], keyspace config.KeyspaceConfig, cacheTTL time.Duration) *CacheService {
	return &CacheService{
		client:   client,
		cache:    cache,
		cacheTTL: cacheTTL,
		logger:   logger,
		keyspace: keyspace,
	}
}

func (s *CacheService) GetLatestRevocationListNumber(ctx context.Context, caID uuid.UUID, partID string) ([]byte, error) {
	num, err := s.client.GetLatestRevocationListNumber(ctx, caID, partID)
	if err != nil {
		return nil, err
	}
	return num.Bytes(), nil
}

func (s *CacheService) GetRevocationList(ctx context.Context, id uuid.UUID) (*x509.RevocationList, error) {
	key := s.keyspace.Key(revocationlist.PrefixCRLByID, id.String())
	return s.crlCachePassThrough(ctx, key, func(ctx context.Context) (*x509.RevocationList, error) {
		revocationList, err := s.client.GetRevocationList(ctx, id)
		if err != nil {
			return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "getting revocation list: %s", id)
		}
		if revocationList.GetArtifact() == nil {
			return nil, oopsie.In(ServiceName).Errorf(ctx, "revocation list %s has no artifact", id)
		}
		return x509.ParseRevocationList(revocationList.GetArtifact().Data)
	})
}

func (s *CacheService) GetByCdp(ctx context.Context, msg *revocation_listv1.CRLDistributionPointRequest) (*x509.RevocationList, error) {
	queryStr := aia.GetCdpQueryKey(msg)
	if queryStr == "" {
		return nil, oopsie.Errorf(ctx, "Unable to derive non-empty query from CDP request")
	}
	prefix := revocationlist.GetCdpPrefix(msg.Freshest)
	key := s.keyspace.Key(prefix, queryStr)
	return s.crlCachePassThrough(ctx, key, func(ctx context.Context) (*x509.RevocationList, error) {
		revocationList, err := s.client.GetLatestRevocationListByCAFingerprint(ctx, msg.CertHash, msg.PartId)
		if err != nil {
			return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "getting latest revocation list for certificate authority fingerprint %q", msg.CertHash)
		}
		if revocationList.GetArtifact() == nil {
			return nil, oopsie.In(ServiceName).Errorf(ctx, "latest revocation list for fingerprint %q has no artifact", msg.CertHash)
		}
		return x509.ParseRevocationList(revocationList.GetArtifact().Data)
	})
}

func (s *CacheService) crlCachePassThrough(ctx context.Context, key string, crlFetcher func(context.Context) (*x509.RevocationList, error)) (*x509.RevocationList, error) {
	// a non-positive configured TTL disables the cache - every call fetches.
	// fresh CRLs matter for revocation latency so caching is opt-in bounded
	if s.cacheTTL <= 0 {
		return crlFetcher(ctx)
	}
	var entry anchor.Entry[[]byte]
	var err error
	entry, err = s.cache.Get(ctx, key)
	if errors.Is(err, anchor.ErrNotFound) {
		// Cache miss, fetch from Pulsar
		revocationList, err := crlFetcher(ctx)
		if err != nil {
			return nil, err
		}
		// Set in cache, bounded by the configured cache TTL
		entry, err = s.cache.Put(ctx, key, revocationList.Raw, anchor.WriteOptions{TTL: s.cacheTTL})
		if err != nil {
			return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "failed to store revocation list on key %s", key)
		}
	} else if err != nil {
		return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "getting revocation list by %s", key)
	}
	// Parse entry
	parsed, err := x509.ParseRevocationList(entry.Value)
	if err != nil {
		return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "getting revocation list by %s", key)
	}
	return parsed, nil
}
