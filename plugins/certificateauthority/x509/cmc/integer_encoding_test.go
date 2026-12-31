package cmc

import (
	"bytes"
	"crypto/aes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"github.com/otpki/otpki-pkg/oids"
	dertest "github.com/otpki/otpki/test/testutil/der"
	"github.com/stretchr/testify/require"
)

func TestAppendTLVDERLengthBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		tag  byte
	}{{"certificates", 0xa0}, {"crls", 0xa1}} {
		t.Run(tc.name, func(t *testing.T) {
			dertest.CheckTLVLengths(t, []byte{tc.tag}, func(value []byte) ([]byte, error) {
				return appendTLV(tc.tag, value)
			}, dertest.LengthCase{Length: 1 << 24, Octets: []byte{0x84, 0x01, 0, 0, 0}})
		})
	}
	encoded, err := appendTLV(0x1f, nil)
	require.Error(t, err)
	require.Nil(t, encoded)
}

func TestAESCBCPaddingBoundaries(t *testing.T) {
	iv := make([]byte, aes.BlockSize)
	parameters, err := asn1.Marshal(iv)
	require.NoError(t, err)
	for _, keyLength := range []int{16, 24, 32} {
		key := make([]byte, keyLength)
		for _, length := range []int{0, 1, 15, 16, 17, 31, 32} {
			plaintext := bytes.Repeat([]byte{0x42}, length)
			original := bytes.Clone(plaintext)
			ciphertext, err := encryptAESCBC(key, iv, plaintext)
			require.NoError(t, err)
			require.True(t, bytes.Equal(original, plaintext), "encryption must not mutate its input")
			require.Equal(t, length+aes.BlockSize-length%aes.BlockSize, len(ciphertext))
			decoded, err := decryptAESCBC(key, encryptedContentInfo{
				ContentType:                oids.OidContentTypeData,
				ContentEncryptionAlgorithm: pkix.AlgorithmIdentifier{Parameters: asn1.RawValue{FullBytes: parameters}},
				EncryptedContent:           ciphertext,
			})
			require.NoError(t, err)
			require.True(t, bytes.Equal(plaintext, decoded))
		}
	}
	ciphertext, err := encryptAESCBC([]byte{1}, iv, []byte("plaintext"))
	require.Error(t, err)
	require.Nil(t, ciphertext)
}
