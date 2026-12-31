package otpki_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	clientcertpb "github.com/otpki/otpki/gen/otpki/public/auth/client_cert/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/stretchr/testify/require"
)

func TestMintedClientCertificateAuthenticatesKeycloakUser(t *testing.T) {
	api.RunWithPermutations(t, map[string]api.TestPermutation{"monolith": api.DefaultTestPermutation["monolith"]}, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		user := cmn.GetCurrentUser(t, client)
		resp, data := client.Post(t, "/v1/auth/users/"+user.Id+":mint-client-certificate", bytes.NewBufferString("{}"))
		api.CheckResponse(t, resp, data, http.StatusOK)
		minted := cmn.UnmarshalAnyProto[*clientcertpb.MintClientCertificateResponse](t, data)
		require.NotEmpty(t, minted.GetCertificatePem())
		require.NotEmpty(t, minted.GetPkcs12Bundle())
		authenticated := cmn.GetCurrentUser(t, client.WithClientCertificate([]byte(minted.GetCertificatePem())))
		require.Equal(t, user.Id, authenticated.Id)
		require.Equal(t, user.OidcSubject, authenticated.OidcSubject)
		untrusted := client.WithClientCertificate(selfSignedClientCert(t, user.Username))
		resp, data = untrusted.Get(t, "/v1/auth/users/me")
		api.CheckResponse(t, resp, data, http.StatusUnauthorized)
	})
}

func selfSignedClientCert(t *testing.T, commonName string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
