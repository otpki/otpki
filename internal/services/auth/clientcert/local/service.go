package local

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/helpers"
	clientcertPB "github.com/otpki/otpki/gen/otpki/public/auth/client_cert/v1"
	"github.com/otpki/otpki/internal/services/auth/clientcert"
	"github.com/otpki/otpki/internal/services/auth/user"
	"github.com/otpki/otpki/internal/services/issuance/key"
	"google.golang.org/protobuf/types/known/timestamppb"
	"software.sslmate.com/src/go-pkcs12"
)

const (
	defaultValidity = 90 * 24 * time.Hour
	maxValidity     = 365 * 24 * time.Hour
)

var (
	_ clientcert.Service = (*Service)(nil)

	pkcs12PasswordCharset = []string{
		"abcdefghijklmnopqrstuvwxyz",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
		"0123456789",
	}
)

// Service implements clientcert.Service. Minted user credentials never touch
// the database, issuer material comes from the issuer store.
type Service struct {
	issuerStore clientcert.Store
	userStore   user.Store
	keyService  key.Service
}

func NewService(
	issuerStore clientcert.Store,
	userStore user.Store,
	keyService key.Service,
) *Service {
	return &Service{
		issuerStore: issuerStore,
		userStore:   userStore,
		keyService:  keyService,
	}
}

func (s *Service) MintClientCertificate(ctx context.Context, req *clientcertPB.MintClientCertificateRequest) (*clientcertPB.MintClientCertificateResponse, error) {
	if req == nil || req.GetUserIdUUID() == uuid.Nil {
		return nil, clientcert.ErrIssuerInvalidData.New(ctx, "user_id is required")
	}
	userData, err := s.userStore.GetUser(ctx, req.GetUserIdUUID())
	if err != nil {
		return nil, err
	}

	issuer, err := s.issuerStore.GetIssuerCertificate(ctx, req.GetIssuerIdUUID())
	if err != nil {
		return nil, err
	}
	issuerBlock, _ := pem.Decode([]byte(issuer.GetCertificatePem()))
	if issuerBlock == nil {
		return nil, clientcert.ErrIssuerInvalidData.New(ctx, "issuer CA certificate is not valid PEM")
	}
	issuerCert, err := x509.ParseCertificate(issuerBlock.Bytes)
	if err != nil {
		return nil, clientcert.ErrIssuerInvalidData.Wrapf(ctx, err, "parsing issuer %s certificate", issuer.GetId())
	}

	commonName := strings.TrimSpace(req.GetCommonName())
	if commonName == "" {
		commonName = userData.Username
	}
	if commonName == "" {
		return nil, clientcert.ErrIssuerInvalidData.New(ctx, "the target user has no username and no common_name was provided")
	}

	validity := req.GetValidity().AsDuration()
	if validity <= 0 {
		validity = defaultValidity
	}
	if validity > maxValidity {
		validity = maxValidity
	}

	keyData, err := s.keyService.GetKey(ctx, issuer.GetKeyIdUUID())
	if err != nil {
		return nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "loading issuer key %s", issuer.GetKeyId())
	}
	signer, ok := keyData.GetSigner()
	if !ok {
		return nil, clientcert.ErrMintFailed.New(ctx, "issuer key does not support signing")
	}

	// the leaf key pair is generated per-request and returned to the caller;
	// it is never persisted
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "generating leaf key")
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil {
		return nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "generating certificate serial")
	}

	now := time.Now()
	notAfter := now.Add(validity)
	if notAfter.After(issuerCert.NotAfter) {
		notAfter = issuerCert.NotAfter
	}

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"OTPKI"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		AuthorityKeyId:        issuerCert.SubjectKeyId,
	}
	if userData.Email != "" {
		template.EmailAddresses = []string{userData.Email}
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, template, issuerCert, leafKey.Public(), signer)
	if err != nil {
		return nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "signing client certificate")
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "parsing issued certificate")
	}

	password := req.GetPkcs12Password()
	generatedPassword := false
	if password == "" {
		password, err = helpers.GeneratePassword(32, pkcs12PasswordCharset)
		if err != nil {
			return nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "generating PKCS12 password")
		}
		generatedPassword = true
	}

	chain, err := x509.ConvertChainToStdX509([]*x509.Certificate{leafCert, issuerCert})
	if err != nil {
		return nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "converting certificate chain")
	}
	bundle, err := pkcs12.Modern2023.WithRand(rand.Reader).Encode(leafKey, chain[0], chain[1:], password)
	if err != nil {
		return nil, clientcert.ErrMintFailed.Wrapf(ctx, err, "encoding PKCS12 bundle")
	}

	result := &clientcertPB.MintClientCertificateResponse{
		Pkcs12Bundle:         bundle,
		CertificatePem:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		IssuerCertificatePem: issuer.GetCertificatePem(),
		NotAfter:             timestamppb.New(leafCert.NotAfter),
	}
	if generatedPassword {
		result.Pkcs12Password = password
	}
	return result, nil
}
