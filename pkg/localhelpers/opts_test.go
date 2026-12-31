package localhelpers

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"math"
	"strconv"
	"testing"

	"github.com/otpki/iogo/crypto/x509"
	"github.com/stretchr/testify/require"
)

type customSignerOpts struct{ hash crypto.Hash }

func (o customSignerOpts) HashFunc() crypto.Hash { return o.hash }

func sessionKeyOptions(length int) crypto.DecrypterOpts {
	return &rsa.PKCS1v15DecryptOptions{SessionKeyLen: length} //nolint:staticcheck // Test legacy option round trips and integer bounds without performing decryption.
}

func TestSignerOptionsRoundTrip(t *testing.T) {
	for _, opts := range []crypto.SignerOpts{
		nil, crypto.Hash(0), crypto.SHA256, crypto.Hash(math.MaxUint32),
		&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: crypto.SHA256},
		&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA512},
		&rsa.PSSOptions{SaltLength: math.MinInt32, Hash: crypto.SHA256},
		&rsa.PSSOptions{SaltLength: math.MaxInt32, Hash: crypto.SHA256},
		&ed25519.Options{Hash: crypto.SHA512, Context: "signing context"},
		&x509.ExtendedSignerOpts{SignatureAlgorithm: x509.SHA256WithRSAPSS, SignerOpts: &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256}},
	} {
		encoded, err := SerializeSignerOpts(opts)
		require.NoError(t, err)
		decoded, err := DeserializeSignerOpts(encoded)
		require.NoError(t, err)
		require.Equal(t, opts, decoded)
	}
	encoded, err := SerializeSignerOpts(customSignerOpts{hash: crypto.SHA256})
	require.NoError(t, err)
	decoded, err := DeserializeSignerOpts(encoded)
	require.NoError(t, err)
	require.Equal(t, crypto.SHA256, decoded)
}

func TestDecrypterOptionsRoundTrip(t *testing.T) {
	for _, opts := range []crypto.DecrypterOpts{
		nil,
		&rsa.OAEPOptions{Hash: crypto.SHA256, Label: []byte("label")},
		&rsa.OAEPOptions{Hash: crypto.Hash(math.MaxUint32)},
		sessionKeyOptions(32),
		sessionKeyOptions(math.MinInt32),
		sessionKeyOptions(math.MaxInt32),
	} {
		encoded, err := SerializeDecrypterOpts(opts)
		require.NoError(t, err)
		decoded, err := DeserializeDecrypterOpts(encoded)
		require.NoError(t, err)
		require.Equal(t, opts, decoded)
	}
}

func TestCryptoOptionsRejectIntegerOverflow(t *testing.T) {
	if strconv.IntSize != 64 {
		t.Skip("native int and uint already fit the protobuf fields on 32-bit platforms")
	}
	hash := crypto.Hash(math.MaxUint32)
	hash++
	tooLarge, tooSmall := int(math.MaxInt32), int(math.MinInt32)
	tooLarge++
	tooSmall--
	for _, opts := range []crypto.SignerOpts{
		hash,
		customSignerOpts{hash: hash},
		&rsa.PSSOptions{SaltLength: tooLarge, Hash: crypto.SHA256},
		&rsa.PSSOptions{SaltLength: tooSmall, Hash: crypto.SHA256},
		&rsa.PSSOptions{Hash: hash},
		&ed25519.Options{Hash: hash},
		&x509.ExtendedSignerOpts{SignatureAlgorithm: x509.SHA256WithRSAPSS, SignerOpts: &rsa.PSSOptions{Hash: hash}},
	} {
		encoded, err := SerializeSignerOpts(opts)
		require.Error(t, err, "options %T must not truncate", opts)
		require.Nil(t, encoded)
	}
	for _, opts := range []crypto.DecrypterOpts{
		&rsa.OAEPOptions{Hash: hash},
		sessionKeyOptions(tooLarge),
		sessionKeyOptions(tooSmall),
	} {
		encoded, err := SerializeDecrypterOpts(opts)
		require.Error(t, err, "options %T must not truncate", opts)
		require.Nil(t, encoded)
	}
}
