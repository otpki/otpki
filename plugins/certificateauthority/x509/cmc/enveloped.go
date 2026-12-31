package cmc

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"

	"github.com/otpki/otpki-pkg/oids"
)

// CMS EnvelopedData support for the encrypted POP challenge/response flow of
// RFC 10002 Section 6.7. The server sends an EncryptedPOP control carrying a
// random POP Proof Value enveloped to the client's new public key; the client
// proves possession by decrypting it and returning a DecryptedPOP control.
//
// Only KeyTransRecipientInfo with RSA key transport is supported for both
// building and decryption; key agreement (KARI) recipients are skipped.

type keyTransRecipientInfo struct {
	Version                int
	RID                    asn1.RawValue
	KeyEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedKey           []byte
}

type encryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedContent           []byte `asn1:"implicit,optional,tag:0"`
}

type envelopedData struct {
	Version              int
	OriginatorInfo       asn1.RawValue `asn1:"implicit,optional,tag:0"`
	RecipientInfos       asn1.RawValue `asn1:"set"`
	EncryptedContentInfo encryptedContentInfo
	UnprotectedAttrs     asn1.RawValue `asn1:"implicit,optional,tag:1"`
}

// POPProofValueFromSeed deterministically derives a POP Proof Value as
// HMAC-SHA256(seed, requestDER), implementing the stateless derivation RFC
// 10002 Section 6.7 suggests (y = F(x,R)) so a CA can keep a single rotating
// seed rather than per-request state.
func POPProofValueFromSeed(seed, requestDER []byte) []byte {
	mac := hmac.New(sha256.New, seed)
	mac.Write(requestDER)
	return mac.Sum(nil)
}

// BuildEncryptedPOP creates the server side of the RFC 10002 Section 6.7
// encrypted POP challenge: an EncryptedPOP control value whose cms field is
// an EnvelopedData encrypting a random POP Proof Value to pub (the public key
// being certified, which is assumed encryption-capable) using RSA PKCS#1 v1.5
// key transport and AES-256-CBC content encryption.
//
// tr is the TaggedRequest being proved; its complete DER encoding is echoed
// in the request field so the client need not retain a copy. When
// recipientSKI is empty the RecipientInfo uses the issuerAndSerialNumber
// form with a NULL issuer and the bodyPartID as the serial, per the RFC.
//
// The returned popProofValue must be retained (or reproducible via
// POPProofValueFromSeed) to verify the client's DecryptedPOP.
func BuildEncryptedPOP(tr *TaggedRequest, pub crypto.PublicKey, recipientSKI []byte) (*EncryptedPOP, []byte, error) {
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, nil, errInvalidf("encrypted POP requires an RSA public key, got %T", pub)
	}
	ppv := make([]byte, 32)
	cek := make([]byte, 32)
	iv := make([]byte, aes.BlockSize)
	for _, b := range [][]byte{ppv, cek} {
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
	}
	if _, err := rand.Read(iv); err != nil {
		return nil, nil, err
	}

	var rid asn1.RawValue
	ktriVersion, edVersion := 0, 0
	if len(recipientSKI) > 0 {
		// rKeyId [0] IMPLICIT SubjectKeyIdentifier.
		rid = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: recipientSKI}
		ktriVersion, edVersion = 2, 2
	} else {
		ias, err := asn1.Marshal(issuerAndSerial{
			// IssuerName encodes as a NULL Name per RFC 10002 6.7.
			IssuerName:   asn1.RawValue{FullBytes: []byte{0x30, 0x00}},
			SerialNumber: big.NewInt(int64(tr.BodyPartID)),
		})
		if err != nil {
			return nil, nil, err
		}
		rid = asn1.RawValue{FullBytes: ias}
	}

	// TODO(ISSPKI-767): Add OAEP-SHA256 as the default with explicit v1.5 compatibility selection and complete CMS parameter handling.
	encKey, err := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, cek) //nolint:staticcheck // Retain legacy challenge emission pending the OAEP compatibility work.
	if err != nil {
		return nil, nil, err
	}
	ktri, err := asn1.Marshal(keyTransRecipientInfo{
		Version:                ktriVersion,
		RID:                    rid,
		KeyEncryptionAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oids.OidRSAEncryption, Parameters: asn1.NullRawValue},
		EncryptedKey:           encKey,
	})
	if err != nil {
		return nil, nil, err
	}

	ciphertext, err := encryptAESCBC(cek, iv, ppv)
	if err != nil {
		return nil, nil, err
	}
	ivDER, err := asn1.Marshal(iv)
	if err != nil {
		return nil, nil, err
	}
	var ivParam asn1.RawValue
	if _, err := asn1.Unmarshal(ivDER, &ivParam); err != nil {
		return nil, nil, err
	}
	ed, err := asn1.Marshal(envelopedData{
		Version:        edVersion,
		RecipientInfos: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: ktri},
		EncryptedContentInfo: encryptedContentInfo{
			ContentType: oids.OidContentTypeData,
			ContentEncryptionAlgorithm: pkix.AlgorithmIdentifier{
				Algorithm:  oids.OidAES256CBC,
				Parameters: ivParam,
			},
			EncryptedContent: ciphertext,
		},
	})
	if err != nil {
		return nil, nil, err
	}
	cms, err := asn1.Marshal(contentInfo{
		ContentType: oids.OidContentTypeEnvelopedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: ed},
	})
	if err != nil {
		return nil, nil, err
	}

	w := sha256.Sum256(ppv)
	ep := &EncryptedPOP{
		Request:      asn1.RawValue{FullBytes: append([]byte(nil), tr.Raw...)},
		CMS:          asn1.RawValue{FullBytes: cms},
		ThePOPAlgID:  pkix.AlgorithmIdentifier{Algorithm: oids.OidHMACWithSHA256, Parameters: asn1.NullRawValue},
		WitnessAlgID: pkix.AlgorithmIdentifier{Algorithm: oids.OidASN1SHA256, Parameters: asn1.NullRawValue},
		Witness:      w[:],
	}
	return ep, ppv, nil
}

// DecryptEncryptedPOP decrypts the EnvelopedData in an EncryptedPOP control
// with dec (the private key corresponding to the certified public key),
// returning the POP Proof Value. The recovered value is checked against the
// control's witness before it is returned. This is the client/RA side of the
// RFC 10002 Section 6.7 exchange; a CMC server uses VerifyDecryptedPOP or
// Request.VerifyDecryptedPOPs to check the client's response instead.
func DecryptEncryptedPOP(ep *EncryptedPOP, dec crypto.Decrypter) ([]byte, error) {
	var ci contentInfo
	if _, err := asn1.Unmarshal(ep.CMS.FullBytes, &ci); err != nil {
		return nil, errInvalid("unmarshaling EncryptedPOP ContentInfo", err)
	}
	if !ci.ContentType.Equal(oids.OidContentTypeEnvelopedData) {
		return nil, errInvalidf("EncryptedPOP cms is %s, not EnvelopedData", ci.ContentType)
	}
	var ed envelopedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &ed); err != nil {
		return nil, errInvalid("unmarshaling EnvelopedData", err)
	}

	var ppv []byte
	var lastErr error
	rest := ed.RecipientInfos.Bytes
	for len(rest) > 0 {
		var ktri keyTransRecipientInfo
		next, err := asn1.Unmarshal(rest, &ktri)
		if err != nil {
			// Non-KeyTrans RecipientInfo alternatives (kari, kekri, ...)
			// are context-tagged and fail to unmarshal as a SEQUENCE.
			break
		}
		rest = next
		ppv, lastErr = decryptEnveloped(&ed, &ktri, dec)
		if lastErr == nil {
			break
		}
	}
	if ppv == nil {
		if lastErr == nil {
			lastErr = errInvalidf("no KeyTransRecipientInfo in EnvelopedData")
		}
		return nil, lastErr
	}
	if err := VerifyEncryptedPOPWitness(*ep, ppv); err != nil {
		return nil, err
	}
	return ppv, nil
}

// decryptEnveloped unwraps the content-encryption key for one recipient and
// decrypts the content.
func decryptEnveloped(ed *envelopedData, ktri *keyTransRecipientInfo, dec crypto.Decrypter) ([]byte, error) {
	var opts crypto.DecrypterOpts
	switch {
	case ktri.KeyEncryptionAlgorithm.Algorithm.Equal(oids.OidRSAEncryption):
		opts = nil // RSA PKCS#1 v1.5
	case ktri.KeyEncryptionAlgorithm.Algorithm.Equal(oids.OidRSAESOAEP):
		params, err := parseRSAOAEPParams(ktri.KeyEncryptionAlgorithm.Parameters)
		if err != nil {
			return nil, err
		}
		opts = &rsa.OAEPOptions{Hash: params}
	default:
		return nil, errInvalidf("unsupported key encryption algorithm %s", ktri.KeyEncryptionAlgorithm.Algorithm)
	}
	cek, err := dec.Decrypt(rand.Reader, ktri.EncryptedKey, opts)
	if err != nil {
		return nil, err
	}
	return decryptAESCBC(cek, ed.EncryptedContentInfo)
}

// rsaOAEPParams extracts the hash algorithm from RSAES-OAEP-params.
type rsaOAEPParams struct {
	HashAlgorithm asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

func parseRSAOAEPParams(params asn1.RawValue) (crypto.Hash, error) {
	h := crypto.SHA1 // hashAlgorithm DEFAULT sha1
	if len(params.FullBytes) == 0 {
		return h, nil
	}
	var p rsaOAEPParams
	if _, err := asn1.Unmarshal(params.FullBytes, &p); err != nil {
		return 0, errInvalid("unmarshaling RSA-OAEP params", err)
	}
	if len(p.HashAlgorithm.FullBytes) > 0 {
		var alg pkix.AlgorithmIdentifier
		if _, err := asn1.Unmarshal(p.HashAlgorithm.FullBytes, &alg); err != nil {
			return 0, errInvalid("unmarshaling RSA-OAEP hashAlgorithm", err)
		}
		h, err := hashForAlg(alg)
		if err != nil {
			return 0, err
		}
		return h, nil
	}
	return h, nil
}

func encryptAESCBC(key, iv, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	pad := aes.BlockSize - len(plaintext)%aes.BlockSize
	padded := append(append([]byte(nil), plaintext...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out, nil
}

func decryptAESCBC(key []byte, eci encryptedContentInfo) ([]byte, error) {
	if len(eci.EncryptedContent) == 0 {
		return nil, errInvalidf("EnvelopedData has no encrypted content")
	}
	if !eci.ContentType.Equal(oids.OidContentTypeData) && !eci.ContentType.Equal(oids.OidCTPKIData) {
		return nil, errInvalidf("unsupported encrypted content type %s", eci.ContentType)
	}
	var iv []byte
	if _, err := asn1.Unmarshal(eci.ContentEncryptionAlgorithm.Parameters.FullBytes, &iv); err != nil {
		return nil, errInvalid("unmarshaling content encryption IV", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != block.BlockSize() || len(eci.EncryptedContent)%block.BlockSize() != 0 {
		return nil, errInvalidf("bad AES-CBC parameters (iv %d bytes, content %d bytes)", len(iv), len(eci.EncryptedContent))
	}
	out := make([]byte, len(eci.EncryptedContent))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, eci.EncryptedContent)
	pad := int(out[len(out)-1])
	if pad == 0 || pad > block.BlockSize() {
		return nil, errInvalidf("bad PKCS#7 padding")
	}
	for _, b := range out[len(out)-pad:] {
		if int(b) != pad {
			return nil, errInvalidf("bad PKCS#7 padding")
		}
	}
	return out[:len(out)-pad], nil
}

// AddEncryptedPOP appends a cmcEncryptedPOP control carrying the challenge
// built by BuildEncryptedPOP. The response should also carry a cmcStatusInfo
// control with status popRequired for the affected body part.
func (b *ResponseBuilder) AddEncryptedPOP(bodyPartID BodyPartID, ep *EncryptedPOP) error {
	return b.AddAttributeTyped(bodyPartID, oids.OidCMCEncryptedPOP, *ep)
}

// VerifyDecryptedPOPs verifies every cmcDecryptedPOP control in the request
// against popProofValue. Each control's bodyPartID selects the TaggedRequest
// (in this request's reqSequence) the proof covers; the MAC is computed over
// that TaggedRequest's complete DER encoding.
//
// Callers that verify against a previously returned challenge may instead use
// VerifyDecryptedPOP with the cached TaggedRequest bytes.
func (r *Request) VerifyDecryptedPOPs(popProofValue []byte) error {
	dps, err := r.DecryptedPOPs()
	if err != nil {
		return err
	}
	for _, dp := range dps {
		var tr *TaggedRequest
		for _, candidate := range r.Requests {
			if candidate.BodyPartID == dp.BodyPartID {
				tr = candidate
				break
			}
		}
		if tr == nil {
			return popFailed("cmcDecryptedPOP references missing body part", nil)
		}
		if err := VerifyDecryptedPOP(dp, popProofValue, tr.Raw); err != nil {
			return err
		}
	}
	return nil
}
