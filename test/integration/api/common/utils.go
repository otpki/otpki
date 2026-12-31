package common

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/google/uuid"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	profilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	"github.com/otpki/otpki/test/integration/api"
	"github.com/otpki/otpki/test/tools"
	"github.com/otpki/pgprotopaginate/paginate"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/durationpb"
)

func GetList[T protoreflect.ProtoMessage](t *testing.T, client *api.Client, routeName string, queryClient *paginate.QueryClient) T {
	t.Helper()
	params, err := paginate.BindQueryStringToStruct(queryClient.Build())
	require.NoError(t, err)
	body, err := protojson.Marshal(paginate.ConvertToProtoRequest(params))
	require.NoError(t, err)
	resp, data := client.Put(t, fmt.Sprintf("/v1/issuance/%s", routeName), bytes.NewReader(body))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[T](t, data)
}

func UnmarshalAnyProto[T protoreflect.ProtoMessage](t *testing.T, data []byte) T {
	t.Helper()
	var message T
	message, ok := message.ProtoReflect().New().Interface().(T)
	if !ok {
		t.Fatal("unexpected protobuf response type")
	}
	err := protojson.Unmarshal(data, message)
	tools.FatalIf(t, err)
	return message
}

func deleteItem(t *testing.T, client *api.Client, endpointPrefix string, id uuid.UUID) {
	t.Helper()
	resp, data := client.Delete(t, fmt.Sprintf("%s%s", endpointPrefix, id), nil)
	api.CheckResponse(t, resp, data, 200)
}

func Bootstrap(t *testing.T, client *api.Client) (caID, caKeyID, rootCertProfID uuid.UUID) {
	t.Helper()
	caKeyID = KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_RSA_4096)
	rootCertProfID = CertProfileCreate(t, client, &profilePB.CertificateProfile{
		Name:             "Testing Root Certificate Profile",
		Description:      "A root certificate profile for testing purposes.",
		Purpose:          profilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
		ValidityDuration: durationpb.New(5 * 365 * 24 * time.Hour),
	})
	ca := &caPB.CertificateAuthority{
		Name:                 "Test Root CA",
		Description:          "A root certificate authority for testing purposes.",
		KeyId:                new(caKeyID.String()),
		Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
		CertificateProfileId: rootCertProfID.String(),
		ProviderId:           "x509",
		ProviderConfig:       X509AuthorityConfigAny("Test Root CA", 30*time.Minute),
	}
	caID = CACreate(t, client, ca)
	return
}

func CreateCSR(t *testing.T, request *x509.CertificateRequest) ([]byte, crypto.PrivateKey) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	tools.FatalIf(t, err)
	request.PublicKey = privateKey.Public()

	csr, err := x509.CreateCertificateRequest(rand.Reader, request, privateKey)
	tools.FatalIf(t, err)
	return csr, privateKey
}
