package x509

import (
	"crypto"
	"errors"
	"io"
	"testing"

	"github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"github.com/stretchr/testify/require"
)

type failingCSRSigner struct {
	crypto.Signer
	err error
}

func (s failingCSRSigner) Sign(_ io.Reader, _ []byte, _ crypto.SignerOpts) ([]byte, error) {
	return nil, s.err
}

func TestCreateSigningRequestRejectsHybridSigningFailure(t *testing.T) {
	provider, err := NewProvider()
	require.NoError(t, err)
	authority := testX509Authority(t, "Hybrid CSR")
	profile := testX509Profile(t)
	signingErr := errors.New("test signing failure")
	for _, failing := range []string{"primary", "alternative"} {
		t.Run(failing, func(t *testing.T) {
			var primary, alternative crypto.Signer = newRequestTestKey(t), newRequestTestKey(t)
			if failing == "primary" {
				primary = failingCSRSigner{Signer: primary, err: signingErr}
			} else {
				alternative = failingCSRSigner{Signer: alternative, err: signingErr}
			}
			artifact, err := provider.CreateSigningRequest(t.Context(), &certificateauthority.CreateSigningRequestRequest{
				CertificateAuthority: authority,
				CertificateProfile:   profile,
				Signer:               primary,
				AlternativeSigner:    alternative,
			})
			require.Error(t, err)
			require.ErrorContains(t, err, signingErr.Error())
			require.Nil(t, artifact)
		})
	}
}
