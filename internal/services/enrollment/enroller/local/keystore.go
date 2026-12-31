package local

import (
	"context"
	"crypto"
	"crypto/rand"
	stdx509 "crypto/x509"
	"encoding/pem"

	"github.com/otpki/iogo/crypto/x509"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/oopsie"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/enrollment/enroller"
	"github.com/otpki/otpki/pkg/localhelpers"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"go.step.sm/crypto/pemutil"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// keystore artifact formats
const (
	keystoreFormatPKCS12 = "pkcs12"
	keystoreFormatPEM    = "pem"
)

// generateServerKey generates the end entity key pair server-side and returns
// the signer plus the request artifact to enroll with. When the caller
// supplied a signing request, it is re-signed with the generated key so the
// requested identity is preserved; otherwise a request is synthesized from
// the end entity's provider configuration.
func (s *Service) generateServerKey(ctx context.Context, request *enroller.EnrollRequest, target *enrollmentTarget, ee *eePB.EndEntity) (crypto.Signer, *caPB.CertificateAuthorityArtifact, error) {
	kg := request.Enrollment.GetServerKeyGeneration()
	if kg == nil {
		return nil, nil, nil
	}
	provider, ok := s.providers[sdk.ID(ee.GetProviderId())]
	if !ok {
		return nil, nil, enroller.ErrEnrollmentInvalidData.Errorf(ctx, "certificate authority provider %q is not available", ee.GetProviderId())
	}
	preparer, ok := provider.(sdk.ServerKeygenRequestPreparer)
	if !ok {
		return nil, nil, enroller.ErrEnrollmentInvalidData.Errorf(ctx, "certificate authority provider %q does not support server key generation", ee.GetProviderId())
	}
	keyType := kg.GetKeyType()
	if keyType == keyPB.KeyType_KEY_TYPE_UNSPECIFIED {
		keyType = keyPB.KeyType_KEY_TYPE_ECDSA_P256
	}
	_, privateKey, err := localhelpers.GenerateKeyPair(keyType)
	if err != nil {
		return nil, nil, enroller.ErrEnrollmentInvalidData.Wrapf(ctx, err, "generating server-side %s key", keyType.String())
	}
	signer, ok := privateKey.(crypto.Signer)
	if !ok {
		return nil, nil, enroller.ErrEnrollmentInvalidData.Errorf(ctx, "generated %s key cannot sign a certificate request", keyType.String())
	}

	artifact, err := preparer.PrepareServerKeygenRequest(ctx, &sdk.ServerKeygenRequest{
		SigningRequest: s.requestArtifact(request, target),
		EndEntity:      ee,
		Protocol:       request.Protocol,
		Signer:         signer,
	})
	if err != nil {
		return nil, nil, err
	}

	return signer, artifact, nil
}

// archiveServerKey stores the issued private key for key recovery when the
// end entity is key recoverable. The store encrypts the PKCS#8 material with
// the environment token before persisting it.
func (s *Service) archiveServerKey(ctx context.Context, ee *eePB.EndEntity, certificateID uuid.UUID, signer crypto.Signer) error {
	if signer == nil || !ee.GetKeyRecoverable() {
		return nil
	}
	keyData, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return oopsie.In(enroller.ServiceName).Wrapf(ctx, err, "serializing server-generated key for key recovery")
	}
	keyType, err := localhelpers.DetermineKeyType(signer.Public())
	if err != nil {
		return oopsie.In(enroller.ServiceName).Wrapf(ctx, err, "determining server-generated key type")
	}
	data := &eePB.EndEntityKeyRecoveryData{
		EndEntityId: ee.GetId(),
		KeyType:     keyType,
		KeyData:     keyData,
	}
	if certificateID != uuid.Nil {
		data.CertificateId = new(string)
		*data.CertificateId = certificateID.String()
	}
	_, err = s.es.SaveEndEntityKeyRecoveryData(ctx, data)
	return err
}

// keystorePassword resolves the password protecting the returned keystore:
// the explicit keystore password wins, then the enrollment credential, then
// the end entity's own password — which is what competitor uses for its
// keystores, and what an inline EE creation carries.
func keystorePassword(keystorePassword, enrollmentPassword, eePassword string) string {
	if keystorePassword != "" {
		return keystorePassword
	}
	if enrollmentPassword != "" {
		return enrollmentPassword
	}
	return eePassword
}

// buildKeystore serializes PKCS#8 key material and the certificate chain into
// the requested keystore format.
func buildKeystore(ctx context.Context, format enrollPB.KeystoreFormat, keyData []byte, chain []*caPB.CertificateAuthorityArtifact, password string) (*caPB.CertificateAuthorityArtifact, error) {
	privateKey, err := x509.ParsePKCS8PrivateKey(keyData)
	if err != nil {
		return nil, enroller.ErrEnrollmentInvalidData.Wrapf(ctx, err, "parsing archived key material")
	}
	certs, err := parseCertificateChain(ctx, chain)
	if err != nil {
		return nil, err
	}
	if format == enrollPB.KeystoreFormat_KEYSTORE_FORMAT_UNSPECIFIED {
		format = enrollPB.KeystoreFormat_KEYSTORE_FORMAT_PKCS12
	}
	switch format {
	case enrollPB.KeystoreFormat_KEYSTORE_FORMAT_PKCS12:
		if len(certs) == 0 {
			return nil, enroller.ErrEnrollmentInvalidData.New(ctx, "a certificate is required to build a PKCS#12 keystore")
		}
		chain, err := x509.ConvertChainToStdX509(certs)
		if err != nil {
			return nil, oopsie.Code(connect.CodeInternal).Wrapf(ctx, err, "failed to convert x509 cert type")
		}
		leaf := chain[0]
		var issuers []*stdx509.Certificate
		if len(chain) > 1 {
			issuers = chain[1:]
		}
		der, err := pkcs12.Modern2023.WithRand(rand.Reader).Encode(privateKey, leaf, issuers, password)
		if err != nil {
			return nil, oopsie.In(enroller.ServiceName).Wrapf(ctx, err, "encoding PKCS#12 keystore")
		}
		return &caPB.CertificateAuthorityArtifact{Format: keystoreFormatPKCS12, Data: der}, nil
	case enrollPB.KeystoreFormat_KEYSTORE_FORMAT_PEM:
		var keyBlock *pem.Block
		if password != "" {
			keyBlock, err = pemutil.EncryptPKCS8PrivateKey(rand.Reader, keyData, []byte(password), stdx509.PEMCipherAES256)
			if err != nil {
				return nil, oopsie.In(enroller.ServiceName).Wrapf(ctx, err, "encrypting PEM private key")
			}
		} else {
			keyBlock = &pem.Block{Type: "PRIVATE KEY", Bytes: keyData}
		}
		out := pem.EncodeToMemory(keyBlock)
		for _, cert := range certs {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
		}
		return &caPB.CertificateAuthorityArtifact{Format: keystoreFormatPEM, Data: out}, nil
	default:
		return nil, enroller.ErrEnrollmentInvalidData.Errorf(ctx, "unsupported keystore format %s", format.String())
	}
}

func parseCertificateChain(ctx context.Context, chain []*caPB.CertificateAuthorityArtifact) ([]*x509.Certificate, error) {
	certs := make([]*x509.Certificate, 0, len(chain))
	for _, artifact := range chain {
		if artifact.GetFormat() != "x509-der" {
			continue
		}
		cert, err := x509.ParseCertificate(artifact.GetData())
		if err != nil {
			return nil, enroller.ErrEnrollmentInvalidData.Wrapf(ctx, err, "parsing certificate chain")
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

// claimKeyRecovery returns archived key material for an end entity marked for
// key recovery, then returns the end entity to GENERATED. The end entity
// password has already been verified by the caller.
func (s *Service) claimKeyRecovery(ctx context.Context, request *enroller.EnrollRequest, target *enrollmentTarget) (*enrollPB.EnrollmentResponse, error) {
	if !target.persisted || target.endEntity == nil {
		return nil, enroller.ErrEnrollmentInvalidData.New(ctx, "key recovery requires an existing end entity")
	}
	recovery := request.Enrollment.GetKeyRecovery()
	eeID := target.endEntity.GetIdUUID()

	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return nil, oopsie.In(enroller.ServiceName).Wrap(ctx, err)
	}
	defer func(ctx context.Context) { _ = tx.Rollback(ctx) }(ctx)
	ctx = sqlDB.ContextWithTx(ctx, tx)

	current, err := s.es.GetEndEntityForUpdate(ctx, eeID)
	if err != nil {
		return nil, err
	}
	if current.GetStatus() != eePB.EndEntityStatus_END_ENTITY_STATUS_KEY_RECOVERY {
		return nil, enroller.ErrEnrollmentInvalidState.New(ctx, "end entity is not marked for key recovery")
	}

	var data *eePB.EndEntityKeyRecoveryData
	if id := recovery.GetKeyRecoveryDataIdUUID(); id.Valid {
		data, err = s.es.GetEndEntityKeyRecoveryData(ctx, id.UUID)
		if err == nil && data.GetEndEntityIdUUID() != eeID {
			return nil, enroller.ErrEnrollmentInvalidData.New(ctx, "key recovery data does not belong to this end entity")
		}
	} else {
		data, err = s.es.GetLatestEndEntityKeyRecoveryData(ctx, eeID)
	}
	if err != nil {
		if oopsie.ConnectCodeOf(err) == connect.CodeNotFound {
			return nil, enroller.ErrEnrollmentInvalidState.New(ctx, "end entity has no archived key material")
		}
		return nil, err
	}

	var certificate *certificatePB.Certificate
	if certID := data.GetCertificateIdUUID(); certID.Valid {
		certificate, err = s.cs.GetCertificate(ctx, certID.UUID)
		if err != nil && oopsie.ConnectCodeOf(err) == connect.CodeNotFound {
			certificate = nil
		} else if err != nil {
			return nil, err
		}
	}
	if certificate == nil {
		// Keys archived before issuance completes (deferred enrollment) have no
		// certificate reference; fall back to the EE's latest active certificate.
		certificate, err = latestActiveCertificate(ctx, s.cs, eeID)
		if err != nil {
			return nil, err
		}
	}
	var chain []*caPB.CertificateAuthorityArtifact
	if certificate != nil {
		chain = certificate.GetCertificateChain()
	}
	keystore, err := buildKeystore(ctx, recovery.GetKeystoreFormat(), data.GetKeyData(), chain, keystorePassword(recovery.GetKeystorePassword(), request.Password, current.GetPasswordClear()))
	if err != nil {
		return nil, err
	}

	// A successful claim consumes the recovery mark, like competitor: the end
	// entity returns to GENERATED and normal enrollment is unlocked.
	if err := s.es.UpdateEndEntityStatus(ctx, eeID, eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED); err != nil {
		return nil, err
	}
	current, err = s.es.GetEndEntity(ctx, eeID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, oopsie.In(enroller.ServiceName).Wrap(ctx, err)
	}
	return &enrollPB.EnrollmentResponse{
		Certificate: certificate,
		EndEntity:   current,
		Keystore:    keystore,
	}, nil
}
