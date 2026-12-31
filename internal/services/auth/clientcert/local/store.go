package local

import (
	"context"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"sync"
	"time"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	kscPB "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/auth/clientcert"
	"github.com/otpki/otpki/internal/services/issuance/key"
	"github.com/otpki/otpki/internal/services/issuance/keystorageconfig"
	"github.com/otpki/pgprotopaginate/paginate"
)

const (
	issuerKSCName = "otpki-user-client-certificates"
	issuerKeyName = "otpki-user-client-ca"
	issuerCN      = "OTPKI User Client Certificate CA"

	issuerValidity    = 10 * 365 * 24 * time.Hour // self-signed issuer CA lifetime
	issuerRenewBefore = 30 * 24 * time.Hour       // rotate issuer when this close to expiry

	softdbkmsDriver = "softdbkms"
)

type Store struct {
	db         database.Querier
	keyService key.Service
	kscStore   keystorageconfig.Store
	kscService keystorageconfig.Service

	bootstrapMu sync.Mutex
}

func NewStore(
	db database.Querier,
	keyService key.Service,
	kscStore keystorageconfig.Store,
	kscService keystorageconfig.Service,
) *Store {
	return &Store{
		db:         db,
		keyService: keyService,
		kscStore:   kscStore,
		kscService: kscService,
	}
}

func (s *Store) GetIssuerCertificate(ctx context.Context, issuerID uuid.UUID) (*authPB.ClientCertificateIssuer, error) {
	if issuerID != uuid.Nil {
		return s.selectIssuer(ctx, issuerID)
	}
	return s.defaultIssuer(ctx)
}

func (s *Store) GetIssuerList(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.ClientCertificateIssuer, *queryPB.PaginationResponse, error) {
	data, meta, err := paginate.ProtoPaginate(
		ctx,
		s.db.Conn(),
		nil,
		"client_cert_issuers",
		query,
		clientcert.ModelToProto,
	)
	if err != nil {
		return nil, nil, oopsie.In(clientcert.ServiceName).Wrap(ctx, err)
	}
	return data, meta, nil
}

// CreateIssuer registers a new issuer backed by an existing signing key. The
// issuer CA certificate is self-signed from that key's public material.
func (s *Store) CreateIssuer(ctx context.Context, name string, keyID uuid.UUID) (*authPB.ClientCertificateIssuer, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, clientcert.ErrIssuerInvalidData.New(ctx, "issuer name is required")
	}

	keyData, err := s.keyService.GetKey(ctx, keyID)
	if err != nil {
		return nil, clientcert.ErrIssuerInvalidData.New(ctx, "issuer signing key not found")
	}
	certDER, err := s.selfSignedIssuerCert(ctx, keyData)
	if err != nil {
		return nil, err
	}
	id, err := s.insertIssuer(ctx, name, keyID, certDER)
	if err != nil {
		return nil, err
	}
	return s.selectIssuer(ctx, id)
}

// DeleteIssuer removes a registered issuer. Deleting the built-in default
// issuer is permitted, it is lazily recreated on next use.
func (s *Store) DeleteIssuer(ctx context.Context, id uuid.UUID) error {
	if err := s.db.DeleteClientCertIssuer(ctx, id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return clientcert.ErrIssuerNotFound.Wrapf(ctx, err, "deleting issuer %s", id)
		}
		return oopsie.In(clientcert.ServiceName).Wrapf(ctx, err, "deleting issuer %s", id)
	}
	return nil
}

// defaultIssuer returns the built-in issuer, lazily bootstrapping it (key
// storage config + signing key + self-signed CA) or rotating it when the
// current issuer certificate nears expiry.
func (s *Store) defaultIssuer(ctx context.Context) (*authPB.ClientCertificateIssuer, error) {
	if issuer, err := s.selectIssuerByName(ctx, clientcert.DefaultIssuerName); err == nil {
		if issuerFresh(issuer) {
			return issuer, nil
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	s.bootstrapMu.Lock()
	defer s.bootstrapMu.Unlock()

	issuer, err := s.selectIssuerByName(ctx, clientcert.DefaultIssuerName)
	switch {
	case err == nil && issuerFresh(issuer):
		return issuer, nil
	case err == nil:
		return s.rotateIssuer(ctx, issuer)
	case errors.Is(err, pgx.ErrNoRows):
		return s.bootstrapIssuer(ctx)
	default:
		return nil, err
	}
}

// issuerFresh reports whether the issuer certificate is outside the rotation
// window; a missing expiry rotates like an expired one.
func issuerFresh(issuer *authPB.ClientCertificateIssuer) bool {
	return time.Until(issuer.GetNotAfter().AsTime()) > issuerRenewBefore
}

func (s *Store) bootstrapIssuer(ctx context.Context) (*authPB.ClientCertificateIssuer, error) {
	keyID, certDER, err := s.createIssuerMaterial(ctx, issuerKeyName)
	if err != nil {
		return nil, err
	}
	id, err := s.insertIssuer(ctx, clientcert.DefaultIssuerName, keyID, certDER)
	if err != nil {
		return nil, err
	}
	return s.selectIssuer(ctx, id)
}

func (s *Store) rotateIssuer(ctx context.Context, issuer *authPB.ClientCertificateIssuer) (*authPB.ClientCertificateIssuer, error) {
	keyID, certDER, err := s.createIssuerMaterial(ctx, issuerKeyName+"-"+time.Now().UTC().Format("20060102150405"))
	if err != nil {
		return nil, err
	}
	if err := s.updateIssuer(ctx, issuer.GetIdUUID(), keyID, certDER); err != nil {
		return nil, err
	}
	return s.selectIssuer(ctx, issuer.GetIdUUID())
}

// createIssuerMaterial lazily creates the issuer key storage config and
// signing key, then produces a fresh self-signed issuer CA certificate.
func (s *Store) createIssuerMaterial(ctx context.Context, keyName string) (uuid.UUID, []byte, error) {
	kscID, err := s.ensureKeyStorageConfig(ctx)
	if err != nil {
		return uuid.Nil, nil, err
	}

	keyID, err := s.keyService.CreateKey(ctx, &keyPB.Key{
		Name:               keyName,
		Description:        "Signing key for administrative user client certificates (OIDC X.509 direct grant)",
		KeyType:            keyPB.KeyType_KEY_TYPE_ECDSA_P384,
		KeyStorageConfigId: kscID.String(),
	})
	if err != nil {
		return uuid.Nil, nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "creating issuer signing key")
	}

	keyData, err := s.keyService.GetKey(ctx, keyID)
	if err != nil {
		return uuid.Nil, nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "loading issuer signing key")
	}
	certDER, err := s.selfSignedIssuerCert(ctx, keyData)
	if err != nil {
		return uuid.Nil, nil, err
	}
	return keyID, certDER, nil
}

// selfSignedIssuerCert builds a self-signed CA certificate from key material.
func (s *Store) selfSignedIssuerCert(ctx context.Context, keyData key.DataProvider) ([]byte, error) {
	signer, ok := keyData.GetSigner()
	if !ok {
		return nil, clientcert.ErrMintFailed.New(ctx, "issuer signing key does not support signing")
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil {
		return nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "generating issuer certificate serial")
	}
	subjectKeyIDHex, err := helpers.GetKeySHA1Hash(keyData.Public())
	if err != nil {
		return nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "hashing issuer public key")
	}
	subjectKeyID, err := hex.DecodeString(subjectKeyIDHex)
	if err != nil {
		return nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "decoding issuer subject key id")
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: issuerCN, Organization: []string{"OTPKI"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(issuerValidity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          subjectKeyID,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, keyData.Public(), signer)
	if err != nil {
		return nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "self-signing issuer certificate")
	}
	return certDER, nil
}

func (s *Store) ensureKeyStorageConfig(ctx context.Context) (uuid.UUID, error) {
	configs, _, err := s.kscStore.GetKeyStorageConfigList(ctx, nil)
	if err != nil {
		return uuid.Nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "listing key storage configs")
	}
	for _, cfg := range configs {
		if cfg.Name == issuerKSCName {
			return cfg.GetIdUUID(), nil
		}
	}

	kscID, err := s.kscService.CreateKeyStorageConfig(ctx, &kscPB.KeyStorageConfig{
		Name:          issuerKSCName,
		Description:   "Internal key storage backing administrative user client certificate issuers",
		KeyDriverType: softdbkmsDriver,
	})
	if err != nil {
		return uuid.Nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "creating issuer key storage config")
	}
	return kscID, nil
}

// --- persistence ---

func (s *Store) insertIssuer(ctx context.Context, name string, keyID uuid.UUID, certificateDER []byte) (uuid.UUID, error) {
	id, err := s.db.InsertClientCertIssuer(ctx, sqlDB.InsertClientCertIssuerParams{
		Name:        name,
		KeyID:       keyID,
		Certificate: certificateDER,
	})
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.Nil, clientcert.ErrIssuerInvalidData.Wrapf(ctx, err, "issuer name %q already exists", name)
		}
		return uuid.Nil, oopsie.In(clientcert.ServiceName).Wrapf(ctx, err, "creating issuer %q", name)
	}
	return id, nil
}

func (s *Store) updateIssuer(ctx context.Context, id uuid.UUID, keyID uuid.UUID, certificateDER []byte) error {
	err := s.db.UpdateClientCertIssuer(ctx, sqlDB.UpdateClientCertIssuerParams{
		ID:          id,
		KeyID:       keyID,
		Certificate: certificateDER,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return clientcert.ErrIssuerNotFound.Wrapf(ctx, err, "updating issuer %s", id)
		}
		return oopsie.In(clientcert.ServiceName).Wrapf(ctx, err, "updating issuer %s", id)
	}
	return nil
}

func (s *Store) selectIssuer(ctx context.Context, id uuid.UUID) (*authPB.ClientCertificateIssuer, error) {
	model, err := s.db.SelectClientCertIssuer(ctx, id)
	if err != nil {
		return nil, wrapSelectErr(ctx, err, "issuer %s", id)
	}
	out, err := clientcert.ModelToProto(&model)
	if err != nil {
		return nil, clientcert.ErrIssuerInvalidData.Wrapf(ctx, err, "parsing issuer %s certificate", id)
	}
	return out, nil
}

func (s *Store) selectIssuerByName(ctx context.Context, name string) (*authPB.ClientCertificateIssuer, error) {
	model, err := s.db.SelectClientCertIssuerByName(ctx, name)
	if err != nil {
		return nil, wrapSelectErr(ctx, err, "issuer %q", name)
	}
	out, err := clientcert.ModelToProto(&model)
	if err != nil {
		return nil, clientcert.ErrIssuerInvalidData.Wrapf(ctx, err, "parsing issuer %q certificate", name)
	}
	return out, nil
}

func wrapSelectErr(ctx context.Context, err error, format string, args ...any) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return clientcert.ErrIssuerNotFound.Wrapf(ctx, err, format, args...)
	}
	return oopsie.In(clientcert.ServiceName).Wrapf(ctx, err, format, args...)
}
