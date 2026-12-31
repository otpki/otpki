package cmc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"github.com/otpki/otpki-pkg/oids"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// attrValueSet wraps complete DER value encodings in the SET OF form used by
// CMS attribute Values fields.
func attrValueSet(t *testing.T, valueDERs ...[]byte) asn1.RawValue {
	t.Helper()
	var contents []byte
	for _, v := range valueDERs {
		contents = append(contents, v...)
	}
	return asn1.RawValue{FullBytes: mustMarshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: contents,
	})}
}

// wrapAuthenticatedData wraps content in a CMS AuthenticatedData ContentInfo
// with an HMAC-SHA-256 MAC over the appropriate input (the DER SET OF
// authAttrs when withAttrs, the eContent octets otherwise). opts mutate the
// assembled AuthenticatedData before encoding, for negative cases.
func wrapAuthenticatedData(t *testing.T, content []byte, eContentType asn1.ObjectIdentifier, key []byte, withAttrs bool, opts ...func(*authenticatedData)) []byte {
	t.Helper()

	var authAttrs, digestAlgField asn1.RawValue
	macInput := content
	if withAttrs {
		sum := sha256.Sum256(content)
		attrs := append(
			mustMarshal(signedAttrsAttribute{
				Type:   oids.OidAttributeContentType,
				Values: attrValueSet(t, mustMarshal(eContentType)),
			}),
			mustMarshal(signedAttrsAttribute{
				Type:   oids.OidAttributeMessageDigest,
				Values: attrValueSet(t, mustMarshal(sum[:])),
			})...,
		)
		authAttrs = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: true, Bytes: attrs}
		macInput = mustMarshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: attrs})

		algDER := mustMarshal(pkix.AlgorithmIdentifier{Algorithm: oids.OidASN1SHA256})
		var seq asn1.RawValue
		_, err := asn1.Unmarshal(algDER, &seq)
		require.NoError(t, err)
		digestAlgField = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: seq.Bytes}
	}

	mac := hmac.New(sha256.New, key)
	mac.Write(macInput)

	ad := authenticatedData{
		Version: 0,
		RecipientInfos: asn1.RawValue{
			Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true,
			Bytes: mustMarshal(struct{ Version int }{0}),
		},
		MACAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: oids.OidHMACWithSHA256},
		DigestAlgorithm: digestAlgField,
		EncapContentInfo: encapsulatedContentInfo{
			EContentType: eContentType,
			EContent:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustMarshal(content)},
		},
		AuthAttrs: authAttrs,
		MAC:       mac.Sum(nil),
	}
	for _, opt := range opts {
		opt(&ad)
	}
	adDER := mustMarshal(ad)
	return mustMarshal(contentInfo{
		ContentType: oids.OidContentTypeAuthenticatedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: adDER},
	})
}

func TestVerifyAuthenticatedDataMAC(t *testing.T) {
	key := []byte("ra-shared-mac-key")
	otherKey := []byte("attacker-key")
	csrDER, _ := buildTestCSR(t, "authdata-mac")
	pkData := buildPKIData(t, nil, taggedCSR(t, 1, csrDER))

	t.Run("content MAC verifies", func(t *testing.T) {
		der := wrapAuthenticatedData(t, pkData, oids.OidCTPKIData, key, false)
		req, err := ParseRequest(der)
		require.NoError(t, err)
		assert.Equal(t, EnvelopeAuthenticatedData, req.Envelope)
		require.NotNil(t, req.Authenticated)
		require.NoError(t, req.VerifyAuthenticatedDataMAC(key))
	})

	t.Run("wrong key", func(t *testing.T) {
		der := wrapAuthenticatedData(t, pkData, oids.OidCTPKIData, key, false)
		req, err := ParseRequest(der)
		require.NoError(t, err)
		err = req.VerifyAuthenticatedDataMAC(otherKey)
		require.Error(t, err)
		se, ok := AsStatusError(err)
		require.True(t, ok)
		assert.Equal(t, FailAuthDataFail, se.FailInfo)
	})

	t.Run("empty key", func(t *testing.T) {
		der := wrapAuthenticatedData(t, pkData, oids.OidCTPKIData, key, false)
		req, err := ParseRequest(der)
		require.NoError(t, err)
		require.Error(t, req.VerifyAuthenticatedDataMAC(nil))
	})

	t.Run("authenticated attributes verify", func(t *testing.T) {
		der := wrapAuthenticatedData(t, pkData, oids.OidCTPKIData, key, true)
		req, err := ParseRequest(der)
		require.NoError(t, err)
		require.NotNil(t, req.Authenticated)
		assert.NotNil(t, req.Authenticated.DigestAlgorithm)
		assert.NotEmpty(t, req.Authenticated.AuthAttrInput)
		require.NoError(t, req.VerifyAuthenticatedDataMAC(key))
	})

	t.Run("attribute content tampering caught by messageDigest", func(t *testing.T) {
		// A different but still valid PKIData: parse succeeds, the MAC over
		// the attribute set still matches, but the embedded messageDigest
		// does not match the swapped content.
		forged := buildPKIData(t, []TaggedAttribute{
			newIntAttr(t, oids.OidCMCTransactionID, 7),
		}, taggedCSR(t, 1, csrDER))
		der := wrapAuthenticatedData(t, pkData, oids.OidCTPKIData, key, true,
			func(ad *authenticatedData) {
				ad.EncapContentInfo.EContent = asn1.RawValue{
					Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true,
					Bytes: mustMarshal(forged),
				}
			})
		req, err := ParseRequest(der)
		require.NoError(t, err)
		err = req.VerifyAuthenticatedDataMAC(key)
		require.Error(t, err)
		se, ok := AsStatusError(err)
		require.True(t, ok)
		assert.Equal(t, FailBadMessageCheck, se.FailInfo)
	})

	t.Run("attributes without digestAlgorithm", func(t *testing.T) {
		der := wrapAuthenticatedData(t, pkData, oids.OidCTPKIData, key, true,
			func(ad *authenticatedData) { ad.DigestAlgorithm = asn1.RawValue{} })
		req, err := ParseRequest(der)
		require.NoError(t, err)
		require.Error(t, req.VerifyAuthenticatedDataMAC(key))
	})

	t.Run("tampered MAC", func(t *testing.T) {
		der := wrapAuthenticatedData(t, pkData, oids.OidCTPKIData, key, false,
			func(ad *authenticatedData) { ad.MAC[0] ^= 0xff })
		req, err := ParseRequest(der)
		require.NoError(t, err)
		err = req.VerifyAuthenticatedDataMAC(key)
		require.Error(t, err)
		se, ok := AsStatusError(err)
		require.True(t, ok)
		assert.Equal(t, FailAuthDataFail, se.FailInfo)
	})

	t.Run("unsupported MAC algorithm", func(t *testing.T) {
		der := wrapAuthenticatedData(t, pkData, oids.OidCTPKIData, key, false,
			func(ad *authenticatedData) {
				ad.MACAlgorithm = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 42}}
			})
		req, err := ParseRequest(der)
		require.NoError(t, err)
		require.Error(t, req.VerifyAuthenticatedDataMAC(key))
	})

	t.Run("not AuthenticatedData", func(t *testing.T) {
		signerKey, signerCert := testSignerKey(t)
		der := wrapSignedData(t, pkData, oids.OidCTPKIData, signerKey, signerCert)
		req, err := ParseRequest(der)
		require.NoError(t, err)
		err = req.VerifyAuthenticatedDataMAC(key)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrNoAuthData)
	})
}

func TestVerifyAuthenticatedDataMACResponse(t *testing.T) {
	key := []byte("ra-shared-mac-key")
	base, err := ParseRequest(msTokenDER(t))
	require.NoError(t, err)
	b, err := NewResponseBuilder(base)
	require.NoError(t, err)
	body, err := b.BuildPKIResponse()
	require.NoError(t, err)

	der := wrapAuthenticatedData(t, body, oids.OidCTPKIResponse, key, true)
	resp, err := ParseResponse(der)
	require.NoError(t, err)
	assert.Equal(t, EnvelopeAuthenticatedData, resp.Envelope)
	require.NoError(t, resp.VerifyAuthenticatedDataMAC(key))
	require.Error(t, resp.VerifyAuthenticatedDataMAC([]byte("nope")))
}

func TestServerAuthenticatedDataMAC(t *testing.T) {
	key := []byte("ra-shared-mac-key")
	unknownOID := asn1.ObjectIdentifier{1, 2, 3, 999}
	listDER, err := MarshalControlList(BodyPartIDRef(7))
	require.NoError(t, err)
	pkData := buildPKIData(t, []TaggedAttribute{
		NewAttribute(1, oids.OidCMCControlProcessed, listDER),
		NewAttribute(2, oids.OidCMCDataReturn, mustMarshal([]byte("echo"))),
		NewAttribute(7, unknownOID, mustMarshal(int64(1))),
	})
	der := wrapAuthenticatedData(t, pkData, oids.OidCTPKIData, key, false)
	signer, signerCert := testSignerKey(t)

	// A verified MAC authenticates the envelope: the processed mark is
	// honored and the unknown control is not reported as failed.
	srv := &Server{Backend: &fakeBackend{}, MACKey: key, Signer: signer, SignerCert: signerCert}
	out, err := srv.Respond(context.Background(), der)
	require.NoError(t, err)
	resp, err := ParseResponse(out)
	require.NoError(t, err)
	infos := statusInfos(t, resp)
	require.NotEmpty(t, infos)
	for _, si := range infos {
		assert.NotEqual(t, StatusFailed, si.CMCStatus)
	}

	// A wrong MAC key rejects the request at the envelope check.
	bad := &Server{Backend: &fakeBackend{}, MACKey: []byte("wrong-key"), Signer: signer, SignerCert: signerCert}
	out, err = bad.Respond(context.Background(), der)
	require.NoError(t, err)
	resp, err = ParseResponse(out)
	require.NoError(t, err)
	var failed bool
	for _, si := range statusInfos(t, resp) {
		if si.CMCStatus == StatusFailed {
			failed = true
		}
	}
	assert.True(t, failed, "invalid MAC must reject the request")
}
