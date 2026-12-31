package cmc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"hash"
	"math/big"
	"testing"
	"time"

	crmf "github.com/otpki/otpki-pkg/crmf"
	pkiutil "github.com/otpki/otpki-pkg/pkiutil"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/oids"
	"github.com/smallstep/pkcs7"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// buildTestCSR creates a signed PKCS#10 request for tests.
func buildTestCSR(t *testing.T, cn string) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: cn},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}, key)
	require.NoError(t, err)
	return der, key
}

// taggedCSR encodes a TaggedRequest selecting tcr (IMPLICIT [0] form).
func taggedCSR(t *testing.T, bpid BodyPartID, csrDER []byte) asn1.RawValue {
	t.Helper()
	inner := append(mustMarshal(int64(bpid)), csrDER...)
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}
}

// buildPKIData marshals a PKIData body from controls and tagged requests.
func buildPKIData(t *testing.T, controls []TaggedAttribute, trs ...asn1.RawValue) []byte {
	t.Helper()
	der, err := asn1.Marshal(PKIData{
		ControlSequence:  controls,
		ReqSequence:      trs,
		CmsSequence:      []TaggedContentInfo{},
		OtherMsgSequence: []OtherMsg{},
	})
	require.NoError(t, err)
	return der
}

// wrapSignedData signs content in a CMS SignedData envelope with the given
// eContentType and returns the ContentInfo DER.
func wrapSignedData(t *testing.T, content []byte, eContentType asn1.ObjectIdentifier, signer crypto.Signer, cert *x509.Certificate) []byte {
	t.Helper()
	sd, err := pkcs7.NewSignedData(content)
	require.NoError(t, err)
	sd.GetSignedData().ContentInfo.ContentType = eContentType
	chain, err := x509.ConvertChainToStdX509([]*x509.Certificate{cert})
	require.NoError(t, err)
	for _, c := range chain {
		sd.AddCertificate(c)
	}
	require.NoError(t, sd.AddSignerChain(chain[0], signer, nil, pkcs7.SignerInfoConfig{}))
	der, err := sd.Finish()
	require.NoError(t, err)
	return der
}

func newIntAttr(t *testing.T, oid asn1.ObjectIdentifier, v int64) TaggedAttribute {
	t.Helper()
	return NewAttribute(0, oid, mustMarshal(v))
}

func newOctetAttr(t *testing.T, bpid BodyPartID, oid asn1.ObjectIdentifier, v []byte) TaggedAttribute {
	t.Helper()
	return NewAttribute(bpid, oid, mustMarshal(v))
}

func TestResponseBuilder_NonceAndTransactionEcho(t *testing.T) {
	csrDER, _ := buildTestCSR(t, "nonce echo")
	nonce := []byte("sender-nonce-0123456789")
	pkData := buildPKIData(t, []TaggedAttribute{
		newIntAttr(t, oids.OidCMCTransactionID, 4207),
		newOctetAttr(t, 0, oids.OidCMCSenderNonce, nonce),
	}, taggedCSR(t, 1, csrDER))

	req, err := ParseRequest(pkData)
	require.NoError(t, err)

	b, err := NewResponseBuilder(req)
	require.NoError(t, err)
	require.NoError(t, b.AddSuccess(BodyPartID(1)))

	respDER, err := b.BuildPKIResponse()
	require.NoError(t, err)
	resp, err := ParseResponse(respDER)
	require.NoError(t, err)

	txnVals := resp.ControlValues(oids.OidCMCTransactionID)
	require.Len(t, txnVals, 1, "cmcTransactionId echo")
	var txn int64
	_, err = asn1.Unmarshal(txnVals[0], &txn)
	require.NoError(t, err)
	assert.Equal(t, int64(4207), txn)

	rnonceVals := resp.ControlValues(oids.OidCMCRecipientNonce)
	require.Len(t, rnonceVals, 1, "cmcRecipientNonce echo")
	var rnonce []byte
	_, err = asn1.Unmarshal(rnonceVals[0], &rnonce)
	require.NoError(t, err)
	assert.Equal(t, nonce, rnonce)
}

func TestVerifyEnvelopeSignatures(t *testing.T) {
	signer, signerCert := testCASigner(t)
	csrDER, _ := buildTestCSR(t, "signed envelope")
	pkData := buildPKIData(t, nil, taggedCSR(t, 1, csrDER))
	signed := wrapSignedData(t, pkData, oids.OidCTPKIData, signer, signerCert)

	req, err := ParseRequest(signed)
	require.NoError(t, err)
	require.Equal(t, EnvelopeSignedData, req.Envelope)
	require.Len(t, req.Signers, 1)

	// Cryptographic verification only.
	certs, err := req.VerifyEnvelopeSignatures(nil)
	require.NoError(t, err)
	require.Len(t, certs, 1)
	assert.True(t, certs[0].Equal(signerCert))

	// Chain verification against a pool that trusts the signer.
	roots := x509.NewCertPool()
	roots.AddCert(signerCert)
	_, err = req.VerifyEnvelopeSignatures(roots)
	require.NoError(t, err)

	// Chain verification against an unrelated pool fails.
	unrelated, unrelatedCert := testCASigner(t)
	_ = unrelated
	wrongRoots := x509.NewCertPool()
	wrongRoots.AddCert(unrelatedCert)
	_, err = req.VerifyEnvelopeSignatures(wrongRoots)
	require.Error(t, err)
	se, ok := AsStatusError(err)
	require.True(t, ok)
	assert.Equal(t, FailBadMessageCheck, se.FailInfo)

	// A corrupted signature fails cryptographic verification.
	tampered := append([]byte(nil), signed...)
	tampered[len(tampered)-1] ^= 0x01
	req, err = ParseRequest(tampered)
	require.NoError(t, err)
	_, err = req.VerifyEnvelopeSignatures(nil)
	require.Error(t, err)

	// A bare PKIData has no signature to verify.
	bare, err := ParseRequest(pkData)
	require.NoError(t, err)
	_, err = bare.VerifyEnvelopeSignatures(nil)
	require.ErrorIs(t, err, ErrNoSigner)
}

func TestVerifyEnvelopeSignatures_Response(t *testing.T) {
	signer, signerCert := testCASigner(t)
	csrDER, _ := buildTestCSR(t, "signed response")
	pkData := buildPKIData(t, nil, taggedCSR(t, 1, csrDER))
	req, err := ParseRequest(pkData)
	require.NoError(t, err)

	b, err := NewResponseBuilder(req)
	require.NoError(t, err)
	require.NoError(t, b.AddSuccess(BodyPartID(1)))
	respDER, err := b.BuildSignedData(signer, signerCert, nil, signerCert)
	require.NoError(t, err)

	resp, err := ParseResponse(respDER)
	require.NoError(t, err)
	certs, err := resp.VerifyEnvelopeSignatures(nil)
	require.NoError(t, err)
	require.Len(t, certs, 1)

	roots := x509.NewCertPool()
	roots.AddCert(signerCert)
	_, err = resp.VerifyEnvelopeSignatures(roots)
	require.NoError(t, err)
}

func TestVerifyEnvelopeSignatures_NoCertsInEnvelope(t *testing.T) {
	// The canned Microsoft token signs with an SKI sid but embeds no
	// certificates: cryptographic verification is impossible without an
	// externally supplied signer certificate.
	req, err := ParseRequest(msTokenDER(t))
	require.NoError(t, err)
	_, err = req.VerifyEnvelopeSignatures(nil)
	require.Error(t, err)
	se, ok := AsStatusError(err)
	require.True(t, ok)
	assert.Equal(t, FailBadMessageCheck, se.FailInfo)
}

func TestVerifyEnvelopeSignatures_RequestKeyWithoutCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	publicKeyBytes, err := key.PublicKey.Bytes()
	require.NoError(t, err)
	ski := sha256.Sum256(publicKeyBytes)
	skiDER, err := asn1.Marshal(ski[:])
	require.NoError(t, err)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: "new CMC key"},
		ExtraExtensions: []pkix.Extension{{Id: oidSubjectKeyIdentifier, Value: skiDER}},
	}, key)
	require.NoError(t, err)
	processed, err := MarshalControlList(BodyPartIDRef(7))
	require.NoError(t, err)
	pkData := buildPKIData(t, []TaggedAttribute{
		NewAttribute(2, oids.OidCMCControlProcessed, processed),
		NewAttribute(7, asn1.ObjectIdentifier{1, 2, 3, 999}, mustMarshal(int64(1))),
	}, taggedCSR(t, 1, csrDER))
	certDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "temporary signer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "temporary signer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)
	signed := wrapSignedData(t, pkData, oids.OidCTPKIData, key, cert)
	var ci contentInfo
	_, err = asn1.Unmarshal(signed, &ci)
	require.NoError(t, err)
	var sd signedDataEnvelope
	_, err = asn1.Unmarshal(ci.Content.Bytes, &sd)
	require.NoError(t, err)
	var si signerInfo
	_, err = asn1.Unmarshal(sd.SignerInfos.Bytes, &si)
	require.NoError(t, err)
	si.Version = 3
	si.SID = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: ski[:]}
	siDER, err := asn1.Marshal(si)
	require.NoError(t, err)
	sd.SignerInfos = asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: siDER}
	sd.Certificates = asn1.RawValue{}
	sdDER, err := asn1.Marshal(sd)
	require.NoError(t, err)
	ci.Content = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdDER}
	signed, err = asn1.Marshal(ci)
	require.NoError(t, err)

	req, err := ParseRequest(signed)
	require.NoError(t, err)
	require.Empty(t, req.Certificates)
	verified, err := req.VerifyEnvelopeSignatures(nil)
	require.NoError(t, err)
	require.Empty(t, verified, "request-key signature is not a verified certificate identity")
	server := &Server{
		Backend: &fakeBackend{issue: func(context.Context, *Request, *TaggedRequest) ([]byte, error) {
			return certDER, nil
		}},
		Signer: key, SignerCert: cert, VerifyEnvelope: true,
	}
	responseDER, err := server.Respond(context.Background(), signed)
	require.NoError(t, err)
	response, err := ParseResponse(responseDER)
	require.NoError(t, err)
	var rejected bool
	for _, info := range statusInfos(t, response) {
		rejected = rejected || info.CMCStatus == StatusFailed
	}
	require.True(t, rejected, "request-key signature must not authorize processed RA controls")

	req.Signers[0].SubjectKeyIdentifier[0] ^= 1
	_, err = req.VerifyEnvelopeSignatures(nil)
	require.Error(t, err)
	req.Signers[0].SubjectKeyIdentifier[0] ^= 1
	req.Signers[0].Signature[0] ^= 1
	_, err = req.VerifyEnvelopeSignatures(nil)
	require.Error(t, err)
}

func TestRequestKeyForSignerCRMF(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	spkiDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	var spki pkiutil.SubjectPublicKeyInfo
	_, err = asn1.Unmarshal(spkiDER, &spki)
	require.NoError(t, err)
	ski := sha256.Sum256(spkiDER)
	skiDER, err := asn1.Marshal(ski[:])
	require.NoError(t, err)
	certReqDER, err := asn1.Marshal(crmf.CertRequest{
		CertReqID: 1,
		CertTemplate: crmf.CertTemplate{
			PublicKey:  spki,
			Extensions: []pkix.Extension{{Id: oidSubjectKeyIdentifier, Value: skiDER}},
		},
	})
	require.NoError(t, err)
	var certReq asn1.RawValue
	_, err = asn1.Unmarshal(certReqDER, &certReq)
	require.NoError(t, err)
	tr := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: certReq.FullBytes}
	req, err := ParseRequest(buildPKIData(t, nil, tr))
	require.NoError(t, err)
	pub, err := req.requestKeyForSigner(ski[:])
	require.NoError(t, err)
	gotSPKI, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	require.Equal(t, spkiDER, gotSPKI)
}

func TestControlProcessed(t *testing.T) {
	csrDER, _ := buildTestCSR(t, "control processed")
	unknownOID := asn1.ObjectIdentifier{1, 2, 3, 999}

	listDER, err := MarshalControlList(BodyPartIDRef(7))
	require.NoError(t, err)

	pkData := buildPKIData(t, []TaggedAttribute{
		NewAttribute(1, oids.OidCMCControlProcessed, listDER),
		// bpid 7 is marked processed upstream; bpid 8 is unhandled.
		NewAttribute(7, unknownOID, mustMarshal(int64(1))),
		NewAttribute(8, unknownOID, mustMarshal(int64(1))),
	}, taggedCSR(t, 1, csrDER))

	req, err := ParseRequest(pkData)
	require.NoError(t, err)

	refs, err := req.ProcessedControls()
	require.NoError(t, err)
	require.Len(t, refs, 1)
	assert.Equal(t, BodyPartID(7), refs[0].BodyPartID)

	supported := func(oid asn1.ObjectIdentifier) bool {
		return oid.Equal(oids.OidCMCSenderNonce)
	}

	// With a verified envelope the processed mark suppresses the bpid-7
	// control; only the unhandled bpid-8 control remains.
	unhandled, err := req.UnhandledControls(supported, true)
	require.NoError(t, err)
	require.Len(t, unhandled, 1)
	assert.Equal(t, BodyPartID(8), unhandled[0].BodyPartID)

	// Without envelope authentication the mark is not trusted: both unknown
	// controls are unhandled.
	unhandled, err = req.UnhandledControls(supported, false)
	require.NoError(t, err)
	require.Len(t, unhandled, 2)
}

func TestEncryptedPOPRoundTrip(t *testing.T) {
	// Client presents an RSA encryption-only key in a tagged request.
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	csrDER, _ := buildTestCSR(t, "encrypted pop")
	tr := taggedCSR(t, 1, csrDER)
	pkData := buildPKIData(t, nil, tr)
	req, err := ParseRequest(pkData)
	require.NoError(t, err)

	// Server builds the challenge for the client's public key.
	ep, ppv, err := BuildEncryptedPOP(req.Requests[0], &clientKey.PublicKey, nil)
	require.NoError(t, err)
	require.Len(t, ppv, 32)

	// The challenge is emitted inside a response control.
	b, err := NewResponseBuilder(req)
	require.NoError(t, err)
	require.NoError(t, b.AddStatus(StatusPOPRequired, []BodyPartID{1}, "pop required", nil, nil))
	require.NoError(t, b.AddEncryptedPOP(0, ep))
	respDER, err := b.BuildPKIResponse()
	require.NoError(t, err)
	resp, err := ParseResponse(respDER)
	require.NoError(t, err)
	require.NotEmpty(t, resp.ControlValues(oids.OidCMCEncryptedPOP), "cmcEncryptedPOP control")

	// Client decrypts the challenge (possession proof) and verifies the
	// witness.
	decPPV, err := DecryptEncryptedPOP(ep, clientKey)
	require.NoError(t, err)
	assert.Equal(t, ppv, decPPV)

	// Client proves possession with a decryptedPOP control in a new request
	// over the same tagged request.
	thePOP, err := ComputeDecryptedPOP(ep.ThePOPAlgID, decPPV, req.Requests[0].Raw)
	require.NoError(t, err)
	dpDER, err := asn1.Marshal(DecryptedPOP{
		BodyPartID:  1,
		ThePOPAlgID: ep.ThePOPAlgID,
		ThePOP:      thePOP,
	})
	require.NoError(t, err)
	second := buildPKIData(t, []TaggedAttribute{
		NewAttribute(0, oids.OidCMCDecryptedPOP, dpDER),
	}, tr)
	req2, err := ParseRequest(second)
	require.NoError(t, err)
	require.NoError(t, req2.VerifyDecryptedPOPs(ppv))

	// A wrong POP Proof Value fails verification.
	wrong := append([]byte(nil), ppv...)
	wrong[0] ^= 0xFF
	require.Error(t, req2.VerifyDecryptedPOPs(wrong))

	// A tampered witness makes the client abort at decrypt time.
	badEP := *ep
	badEP.Witness = append([]byte(nil), ep.Witness...)
	badEP.Witness[0] ^= 0xFF
	_, err = DecryptEncryptedPOP(&badEP, clientKey)
	require.Error(t, err)
}

func TestEncryptedPOP_SKIRecipient(t *testing.T) {
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	csrDER, _ := buildTestCSR(t, "encrypted pop ski")
	tr := taggedCSR(t, 5, csrDER)
	pkData := buildPKIData(t, nil, tr)
	req, err := ParseRequest(pkData)
	require.NoError(t, err)

	ep, ppv, err := BuildEncryptedPOP(req.Requests[0], &clientKey.PublicKey, []byte("test-ski-bytes"))
	require.NoError(t, err)
	decPPV, err := DecryptEncryptedPOP(ep, clientKey)
	require.NoError(t, err)
	assert.Equal(t, ppv, decPPV)
}

func TestPOPProofValueFromSeed(t *testing.T) {
	a := POPProofValueFromSeed([]byte("seed"), []byte("request-der"))
	b := POPProofValueFromSeed([]byte("seed"), []byte("request-der"))
	c := POPProofValueFromSeed([]byte("other"), []byte("request-der"))
	assert.Equal(t, a, b)
	assert.NotEqual(t, a, c)
	assert.Len(t, a, 32)
}

func TestParseRequest_BadBodyPartID(t *testing.T) {
	csrDER, _ := buildTestCSR(t, "bad id")
	inner := append(mustMarshal(int64(-1)), csrDER...)
	tr := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}
	_, err := ParseRequest(buildPKIData(t, nil, tr))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bodyPartID")

	// Trailing garbage after the certification request is rejected too.
	inner = append(mustMarshal(int64(1)), csrDER...)
	inner = append(inner, mustMarshal(int64(9))...)
	tr = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}
	_, err = ParseRequest(buildPKIData(t, nil, tr))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "trailing")
}

// crmfPOPOSigningKey builds a CMC request carrying one CRMF CertReqMsg whose
// popo is a signature-style POPOSigningKey. certKey is the certified public
// key; signKey produces the POP signature (they differ for a bad POP). When
// withInput is true, the signature is computed over the DER-encoded
// POPOSigningKeyInput (RFC 4211 Section 5.2); otherwise it covers the certReq
// directly.
func crmfPOPOSigningKey(t *testing.T, certKey, signKey *ecdsa.PrivateKey, withInput bool) []byte {
	t.Helper()
	pubDER, err := x509.MarshalPKIXPublicKey(&certKey.PublicKey)
	require.NoError(t, err)
	var spki pkiutil.SubjectPublicKeyInfo
	_, err = asn1.Unmarshal(pubDER, &spki)
	require.NoError(t, err)

	certReqDER, err := asn1.Marshal(crmf.CertRequest{
		CertReqID:    1,
		CertTemplate: crmf.CertTemplate{PublicKey: spki},
	})
	require.NoError(t, err)

	// POPOSigningKeyInput ::= SEQUENCE { sender [0] GeneralName OPTIONAL,
	// publicKeyMacValue PKMACValue } — sender omitted for the test.
	var pskBody []byte
	signedContent := certReqDER
	if withInput {
		macValue, err := asn1.Marshal(struct {
			AlgID pkix.AlgorithmIdentifier
			MAC   asn1.BitString
		}{
			AlgID: pkix.AlgorithmIdentifier{Algorithm: oids.OidHMACWithSHA256, Parameters: asn1.NullRawValue},
			MAC:   asn1.BitString{Bytes: []byte("mac-value"), BitLength: 72},
		})
		require.NoError(t, err)
		pskiDER, err := asn1.Marshal(asn1.RawValue{
			Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: macValue,
		})
		require.NoError(t, err)
		var pski asn1.RawValue
		_, err = asn1.Unmarshal(pskiDER, &pski)
		require.NoError(t, err)
		pskBody = append(pskBody, mustMarshal(asn1.RawValue{
			Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: pski.Bytes,
		})...)
		signedContent = pskiDER
	}
	sum := sha256.Sum256(signedContent)
	sig, err := ecdsa.SignASN1(rand.Reader, signKey, sum[:])
	require.NoError(t, err)
	pskBody = append(pskBody, mustMarshal(pkix.AlgorithmIdentifier{Algorithm: oids.OidSignatureECDSAWithSHA256})...)
	pskBody = append(pskBody, mustMarshal(asn1.BitString{Bytes: sig, BitLength: len(sig) * 8})...)
	pskDER, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: pskBody,
	})
	require.NoError(t, err)
	var psk asn1.RawValue
	_, err = asn1.Unmarshal(pskDER, &psk)
	require.NoError(t, err)

	// popo [1] IMPLICIT POPOSigningKey inside the CertReqMsg SEQUENCE.
	popo := mustMarshal(asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: psk.Bytes,
	})
	var certReq asn1.RawValue
	_, err = asn1.Unmarshal(certReqDER, &certReq)
	require.NoError(t, err)
	tr := asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true,
		Bytes: append(certReq.FullBytes, popo...),
	}
	return buildPKIData(t, nil, tr)
}

func TestCRMFPOPSignature(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// Signature over the certReq.
	req, err := ParseRequest(crmfPOPOSigningKey(t, key, key, false))
	require.NoError(t, err)
	require.NoError(t, req.VerifyTaggedRequestPOP(req.Requests[0], false))

	// Signature over poposkInput.
	req, err = ParseRequest(crmfPOPOSigningKey(t, key, key, true))
	require.NoError(t, err)
	require.NoError(t, req.VerifyTaggedRequestPOP(req.Requests[0], false))

	// A signature not under the certified key fails.
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	req, err = ParseRequest(crmfPOPOSigningKey(t, key, other, false))
	require.NoError(t, err)
	require.Error(t, req.VerifyTaggedRequestPOP(req.Requests[0], false))
}

// identityProofWitness computes the RFC 10002 Section 6.2 witness:
// MAC(key = hash(secret [|| identification]), data = reqSequence).
func identityProofWitness(t *testing.T, hashFn func() hash.Hash, reqSeqDER, secret []byte, ident string) []byte {
	t.Helper()
	if ident != "" {
		secret = append(append([]byte(nil), secret...), ident...)
	}
	h := hashFn()
	h.Write(secret)
	mac := hmac.New(hashFn, h.Sum(nil))
	mac.Write(reqSeqDER)
	return mac.Sum(nil)
}

func TestVerifyIdentityProofSharedSecret(t *testing.T) {
	csrDER, _ := buildTestCSR(t, "id proof")
	tr := taggedCSR(t, 1, csrDER)
	reqSeqDER := mustMarshal([]asn1.RawValue{tr})
	secret := []byte("s3cret-token")

	reqWith := func(attrs ...TaggedAttribute) *Request {
		req, err := ParseRequest(buildPKIData(t, attrs, tr))
		require.NoError(t, err)
		return req
	}
	attr := func(oid asn1.ObjectIdentifier, v any) TaggedAttribute {
		return NewAttribute(0, oid, mustMarshal(v))
	}

	t.Run("V1 valid", func(t *testing.T) {
		w := identityProofWitness(t, sha1.New, reqSeqDER, secret, "")
		req := reqWith(attr(oids.OidCMCIdentityProof, w))
		require.NoError(t, req.VerifyIdentityProof(secret))
	})

	t.Run("V1 with identification", func(t *testing.T) {
		w := identityProofWitness(t, sha1.New, reqSeqDER, secret, "host-7")
		req := reqWith(
			attr(oids.OidCMCIdentityProof, w),
			attr(oids.OidCMCIdentification, "host-7"),
		)
		require.NoError(t, req.VerifyIdentityProof(secret))
	})

	t.Run("V1 wrong secret", func(t *testing.T) {
		w := identityProofWitness(t, sha1.New, reqSeqDER, []byte("other"), "")
		req := reqWith(attr(oids.OidCMCIdentityProof, w))
		err := req.VerifyIdentityProof(secret)
		se, ok := AsStatusError(err)
		require.True(t, ok)
		assert.Equal(t, FailBadIdentity, se.FailInfo)
	})

	t.Run("V1 bare hash rejected", func(t *testing.T) {
		// The forgeable unkeyed witness: anyone can compute it, so it must
		// not verify even when the server knows the real secret.
		bare := sha256.Sum256(reqSeqDER)
		req := reqWith(attr(oids.OidCMCIdentityProof, bare[:]))
		require.Error(t, req.VerifyIdentityProof(secret))
	})

	t.Run("V1 no secret configured", func(t *testing.T) {
		req := reqWith(attr(oids.OidCMCIdentityProof, []byte("anything")))
		err := req.VerifyIdentityProof(nil)
		se, ok := AsStatusError(err)
		require.True(t, ok)
		assert.Equal(t, FailBadIdentity, se.FailInfo)
	})

	t.Run("V1 absent", func(t *testing.T) {
		require.NoError(t, reqWith().VerifyIdentityProof(nil))
	})

	t.Run("V2 valid", func(t *testing.T) {
		w := identityProofWitness(t, sha256.New, reqSeqDER, secret, "")
		p := IdentityProofV2{
			ProofAlgID: pkix.AlgorithmIdentifier{Algorithm: oids.OidASN1SHA256},
			MACAlgID:   pkix.AlgorithmIdentifier{Algorithm: oids.OidHMACWithSHA256},
			Witness:    w,
		}
		req := reqWith(attr(oids.OidCMCIdentityProofV2, p))
		require.NoError(t, req.VerifyIdentityProofV2(secret))
	})

	t.Run("V2 wrong secret", func(t *testing.T) {
		w := identityProofWitness(t, sha256.New, reqSeqDER, []byte("other"), "")
		p := IdentityProofV2{
			ProofAlgID: pkix.AlgorithmIdentifier{Algorithm: oids.OidASN1SHA256},
			MACAlgID:   pkix.AlgorithmIdentifier{Algorithm: oids.OidHMACWithSHA256},
			Witness:    w,
		}
		req := reqWith(attr(oids.OidCMCIdentityProofV2, p))
		require.Error(t, req.VerifyIdentityProofV2(secret))
	})

	t.Run("V2 unsupported MAC rejected", func(t *testing.T) {
		p := IdentityProofV2{
			ProofAlgID: pkix.AlgorithmIdentifier{Algorithm: oids.OidASN1SHA256},
			MACAlgID:   pkix.AlgorithmIdentifier{Algorithm: oids.OidASN1SHA256},
			Witness:    []byte("x"),
		}
		req := reqWith(attr(oids.OidCMCIdentityProofV2, p))
		require.Error(t, req.VerifyIdentityProofV2(secret))
	})
}
