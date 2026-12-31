package otpki_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	stdx509 "crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	caPublicPB "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_authority/v1"
	keyServicePB "github.com/otpki/otpki/gen/otpki/public/issuance/key/v1"
	x509ca "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	softdbkmsv1 "github.com/otpki/otpki/plugins/keydriver/softdbkms/gen/otpki/public/plugin/key_driver/softdbkms/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/otpki/otpki/test/tools"
	"github.com/stretchr/testify/assert"
	"go.step.sm/crypto/pemutil"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestImportRoutes(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()

		t.Run("ImportKeyEncryptedPKCS8", func(t *testing.T) {
			t.Parallel()

			keyStorageConfigID := cmn.KeyConfigCreateSimple(t, client).Id

			privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
			tools.FatalIf(t, err)

			privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
			tools.FatalIf(t, err)

			encryptedBlock, err := pemutil.EncryptPKCS8PrivateKey(
				rand.Reader,
				privateKeyDER,
				[]byte("secret"),
				stdx509.PEMCipherAES256,
			)
			tools.FatalIf(t, err)

			importReqAny, err := anypb.New(&softdbkmsv1.ImportKeyPluginRequest{
				KeyDataBytes: pem.EncodeToMemory(encryptedBlock),
				Password:     "secret",
			})
			tools.FatalIf(t, err)

			req := keyServicePB.CreateKeyRequest{
				Key: &keyPB.Key{
					Name:               "integration-import-key",
					KeyType:            keyPB.KeyType_KEY_TYPE_RSA_2048,
					KeyStorageConfigId: keyStorageConfigID,
					KeyDriverType:      "softdbkms",
					KeyConfigData:      importReqAny,
				},
			}

			jsonReq, err := protojson.Marshal(req.Key)
			tools.FatalIf(t, err)

			resp, data := client.Post(t, "/v1/issuance/keys", bytes.NewBuffer(jsonReq))
			api.CheckResponse(t, resp, data, 200)

			createResp := cmn.UnmarshalAnyProto[*keyServicePB.CreateKeyResponse](t, data)
			keyResp := cmn.GetKey(t, client, createResp.GetIdUUID())
			assert.NotNil(t, keyResp.Key, "expected imported key")
			assert.NotZero(t, keyResp.Key.Id, "expected imported key ID")
			assert.NotEmpty(t, keyResp.Key.PublicKeyPem, "expected imported key public key")
		})

		t.Run("ImportKeyEncryptedPKCS8WrongPassword", func(t *testing.T) {
			t.Parallel()

			keyStorageConfigID := cmn.KeyConfigCreateSimple(t, client).Id

			privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
			tools.FatalIf(t, err)

			privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
			tools.FatalIf(t, err)

			encryptedBlock, err := pemutil.EncryptPKCS8PrivateKey(
				rand.Reader,
				privateKeyDER,
				[]byte("secret"),
				stdx509.PEMCipherAES256,
			)
			tools.FatalIf(t, err)

			importReqAny, err := anypb.New(&softdbkmsv1.ImportKeyPluginRequest{
				KeyDataBytes: pem.EncodeToMemory(encryptedBlock),
				Password:     "wrong",
			})
			tools.FatalIf(t, err)

			req := keyServicePB.CreateKeyRequest{
				Key: &keyPB.Key{
					Name:               "integration-import-key-bad-password",
					KeyType:            keyPB.KeyType_KEY_TYPE_RSA_2048,
					KeyStorageConfigId: keyStorageConfigID,
					KeyDriverType:      "softdbkms",
					KeyConfigData:      importReqAny,
				},
			}

			jsonReq, err := protojson.Marshal(req.Key)
			tools.FatalIf(t, err)

			resp, data := client.Post(t, "/v1/issuance/keys", bytes.NewBuffer(jsonReq))
			api.CheckResponse(t, resp, data, 400)
			if !bytes.Contains(data, []byte(`"code":3`)) {
				t.Fatalf("expected connect invalid_argument code 3, got: %s", string(data))
			}
		})

		t.Run("ImportCertificateAuthorityOpenSSH", func(t *testing.T) {
			t.Parallel()

			keyStorageConfigID := cmn.KeyConfigCreateSimple(t, client).Id

			certificatePEM, privateKeyPEM := generateCAImportMaterial(t)

			certProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
				Name:             "IMPORTED CA ROOT PROFILE",
				Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
				ValidityDuration: durationpb.New(24 * time.Hour),
			})

			caProviderConfig, err := anypb.New(&x509ca.AuthorityConfig{
				SubjectDnAttributes: []*x509pb.SubjectDNAttribute{
					{
						AttributeType:  x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
						AttributeValue: "Imported OpenSSH CA",
					},
				},
				SignatureAlgorithm: x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_SHA256_WITH_RSA,
				CrlValidityPeriod:  durationpb.New(time.Hour),
			})
			tools.FatalIf(t, err)

			keyImportAny, err := anypb.New(&softdbkmsv1.ImportKeyPluginRequest{
				KeyDataBytes: privateKeyPEM,
			})
			tools.FatalIf(t, err)

			importReq := caPublicPB.ImportCertificateAuthorityRequest{
				CertificateAuthority: &caPB.CertificateAuthority{
					Name:                 "Imported OpenSSH CA",
					Description:          "Integration test imported CA",
					Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
					CertificateProfileId: certProfileID.String(),
					ProviderId:           "x509",
					ProviderConfig:       caProviderConfig,
				},
				KeyConfig: &keyPB.Key{
					Name:               "integration-import-ca-key",
					KeyType:            keyPB.KeyType_KEY_TYPE_RSA_2048,
					KeyStorageConfigId: keyStorageConfigID,
					KeyDriverType:      "softdbkms",
					KeyConfigData:      keyImportAny,
				},
				KeyFormat:   "openssh-private-key",
				KeyMaterial: privateKeyPEM,
				CertificateChain: []*caPB.CertificateAuthorityArtifact{
					{
						Format: "x509-pem",
						Data:   certificatePEM,
					},
				},
			}

			jsonReq, err := protojson.Marshal(&importReq)
			tools.FatalIf(t, err)

			resp, data := client.Post(t, "/v1/issuance/certificate-authorities/import", bytes.NewBuffer(jsonReq))
			api.CheckResponse(t, resp, data, 200)

			importResp := cmn.UnmarshalAnyProto[*caPublicPB.ImportCertificateAuthorityResponse](t, data)
			caResp := cmn.GetCA(t, client, importResp.CertificateAuthority.GetIdUUID())
			assert.NotZero(
				t,
				caResp.CertificateAuthority.Id,
				"expected imported certificate authority ID",
			)
			assert.NotZero(
				t,
				caResp.CertificateAuthority.GetKeyId(),
				"expected imported certificate authority key ID",
			)
		})
	})
}

func generateCAImportMaterial(t *testing.T) ([]byte, []byte) {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	tools.FatalIf(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Imported OpenSSH CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	tools.FatalIf(t, err)

	certificatePEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certificateDER,
	})

	privateKeyBlock, err := ssh.MarshalPrivateKey(privateKey, "otpki-test")
	tools.FatalIf(t, err)

	return certificatePEM, pem.EncodeToMemory(privateKeyBlock)
}
