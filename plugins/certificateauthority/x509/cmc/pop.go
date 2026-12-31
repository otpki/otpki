package cmc

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- Legacy CMC identityProof uses SHA-1/HMAC-SHA1 as defined by RFC 10002 section 6.2.2.
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"hash"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/crmf"
	"github.com/otpki/otpki-pkg/oids"
	"github.com/otpki/otpki-pkg/pkiutil"
)

// Proof-of-possession errors. These are surfaced as CMCStatusError values so
// responders can emit cmcStatusInfo with the right failInfo.
var (
	ErrPOPRequired = errors.New("proof of possession required")
	ErrPOPFailed   = errors.New("proof of possession verification failed")
)

func popRequired(msg string) error {
	return &StatusError{Status: StatusPOPRequired, FailInfo: FailPOPRequired, Message: msg, Err: ErrPOPRequired}
}

func popFailed(msg string, err error) error {
	return &StatusError{Status: StatusFailed, FailInfo: FailPOPFailed, Message: msg, Err: err}
}

// POPOSigningKey ::= SEQUENCE { poposkInput [0] IMPLICIT
// POPOSigningKeyInput OPTIONAL, algorithmIdentifier AlgorithmIdentifier,
// signature BIT STRING }
type POPOSigningKey struct {
	PoposkInput         asn1.RawValue `asn1:"optional,tag:0"`
	AlgorithmIdentifier pkix.AlgorithmIdentifier
	Signature           asn1.BitString
}

// hashForAlg maps a digest AlgorithmIdentifier to a crypto.Hash.
func hashForAlg(alg pkix.AlgorithmIdentifier) (crypto.Hash, error) {
	switch {
	case alg.Algorithm.Equal(oids.OidASN1SHA256):
		return crypto.SHA256, nil
	case alg.Algorithm.Equal(oids.OidASN1SHA384):
		return crypto.SHA384, nil
	case alg.Algorithm.Equal(oids.OidASN1SHA512):
		return crypto.SHA512, nil
	case alg.Algorithm.Equal(oids.OidASN1SHA1):
		return crypto.SHA1, nil
	case alg.Algorithm.Equal(oids.OidASN1SHA224):
		return crypto.SHA224, nil
	}
	return 0, errInvalidf("unsupported CMC hash algorithm %s", alg.Algorithm)
}

func digest(hashAlg crypto.Hash, data []byte) []byte {
	var h hash.Hash
	switch hashAlg {
	case crypto.SHA1:
		h = sha1.New() // #nosec G401 -- Legacy CMC controls require their defined or explicitly identified digest; changing it breaks proof verification.
	case crypto.SHA256:
		h = sha256.New()
	case crypto.SHA384:
		h = sha512.New384()
	case crypto.SHA512:
		h = sha512.New()
	default:
		h = hashAlg.New()
	}
	h.Write(data)
	return h.Sum(nil)
}

// identityFailed wraps a Proof-of-Identity verification failure; RFC 10002
// Section 6.2.1 mandates failInfo badIdentity.
func identityFailed(msg string) error {
	return &StatusError{Status: StatusFailed, FailInfo: FailBadIdentity, Message: msg, Err: ErrPOPFailed}
}

// identityProofKey derives the identity-proof MAC key: hash_secret of the
// shared-secret (a UTF-8 string). When an Identification control is present,
// the concatenation secret || identity is hashed instead (RFC 10002
// Section 6.2.3).
func (r *Request) identityProofKey(hashAlg crypto.Hash, secret []byte) []byte {
	if ids, _ := r.Identification(); len(ids) > 0 {
		secret = append(append([]byte(nil), secret...), ids[0]...)
	}
	return digest(hashAlg, secret)
}

// VerifyIdentityProof checks a cmcIdentityProof control value against the
// request's reqSequence. Per RFC 10002 Section 6.2.2 the witness is
// HMAC-SHA1 keyed by SHA-1(secret), where secret is a client/server
// shared-secret provisioned out-of-band. Returns nil when no identityProof
// control is present; a present control cannot be verified without the
// shared secret and fails with badIdentity.
//
// The identity proof establishes message origination, not key possession —
// it is not a substitute for per-request POP verification.
func (r *Request) VerifyIdentityProof(secret []byte) error {
	proof, err := r.IdentityProof()
	if err != nil {
		return err
	}
	if proof == nil {
		return nil
	}
	if len(secret) == 0 {
		return identityFailed("cmcIdentityProof present but no shared secret is available")
	}
	if r.RawReqSequence == nil {
		return identityFailed("identity proof present but reqSequence bytes unavailable")
	}
	mac := hmac.New(sha1.New, r.identityProofKey(crypto.SHA1, secret))
	mac.Write(r.RawReqSequence)
	if !hmac.Equal(mac.Sum(nil), proof) {
		return identityFailed("cmcIdentityProof witness mismatch")
	}
	return nil
}

// VerifyIdentityProofV2 checks a cmcIdentityProofV2 control value. The witness
// is MAC(macAlgID, key=hash_proofAlgID(secret)) applied to the DER encoding of
// the reqSequence field (RFC 10002 Section 6.2.1). Returns nil when no
// identityProofV2 control is present; a present control cannot be verified
// without the shared secret and fails with badIdentity.
func (r *Request) VerifyIdentityProofV2(secret []byte) error {
	p, err := r.IdentityProofV2()
	if err != nil {
		return err
	}
	if p == nil {
		return nil
	}
	if len(secret) == 0 {
		return identityFailed("cmcIdentityProofV2 present but no shared secret is available")
	}
	if r.RawReqSequence == nil {
		return identityFailed("identity proof v2 present but reqSequence bytes unavailable")
	}
	hash, err := hashForAlg(p.ProofAlgID)
	if err != nil {
		return err
	}
	macHash, err := hmacHashForAlg(p.MACAlgID)
	if err != nil {
		return err
	}
	mac := hmac.New(macHash.New, r.identityProofKey(hash, secret))
	mac.Write(r.RawReqSequence)
	if !hmac.Equal(mac.Sum(nil), p.Witness) {
		return identityFailed("cmcIdentityProofV2 witness mismatch")
	}
	return nil
}

// hmacHashForAlg maps an HMAC AlgorithmIdentifier (RFC 8018) to a crypto.Hash.
func hmacHashForAlg(alg pkix.AlgorithmIdentifier) (crypto.Hash, error) {
	switch {
	case alg.Algorithm.Equal(oids.OidHMACWithSHA256):
		return crypto.SHA256, nil
	case alg.Algorithm.Equal(oids.OidHMACWithSHA384):
		return crypto.SHA384, nil
	case alg.Algorithm.Equal(oids.OidHMACWithSHA512):
		return crypto.SHA512, nil
	case alg.Algorithm.Equal(oids.OidHMACWithSHA1_PKCS), alg.Algorithm.Equal(oids.OidHMACWithSHA1_IKE):
		return crypto.SHA1, nil
	}
	return 0, errInvalidf("unsupported CMC MAC algorithm %s", alg.Algorithm)
}

// ComputeDecryptedPOP computes the thePOP value a client returns in a
// cmcDecryptedPOP control: MAC_thePOPAlgID(key=popProofValue, data=request).
// popProofValue is the server's POP Proof Value the client recovered from the
// EncryptedPOP's CMS layer; only the first 64 bytes are used as the key (per
// RFC 10002 Section 6.7).
func ComputeDecryptedPOP(thePOPAlgID pkix.AlgorithmIdentifier, popProofValue, request []byte) ([]byte, error) {
	h, err := hmacHashForAlg(thePOPAlgID)
	if err != nil {
		return nil, err
	}
	if len(popProofValue) > 64 {
		popProofValue = popProofValue[:64]
	}
	mac := hmac.New(h.New, popProofValue)
	mac.Write(request)
	return mac.Sum(nil), nil
}

// VerifyDecryptedPOP verifies a cmcDecryptedPOP control against the server's
// POP Proof Value and the DER encoding of the request being proved — the
// complete TaggedRequest encoding (TaggedRequest.Raw). It returns
// ErrPOPFailed on mismatch.
func VerifyDecryptedPOP(dp DecryptedPOP, popProofValue, request []byte) error {
	want, err := ComputeDecryptedPOP(dp.ThePOPAlgID, popProofValue, request)
	if err != nil {
		return err
	}
	if !bytes.Equal(want, dp.ThePOP) {
		return popFailed("cmcDecryptedPOP value mismatch", ErrPOPFailed)
	}
	return nil
}

// VerifyEncryptedPOPWitness checks an EncryptedPOP's witness field, which is
// H_witnessAlgID(POP Proof Value) per RFC 10002 Section 6.7.
func VerifyEncryptedPOPWitness(ep EncryptedPOP, popProofValue []byte) error {
	h, err := hashForAlg(ep.WitnessAlgID)
	if err != nil {
		return err
	}
	if want := digest(h, popProofValue); !bytes.Equal(want, ep.Witness) {
		return popFailed("cmcEncryptedPOP witness mismatch", ErrPOPFailed)
	}
	return nil
}

// VerifyCertReqMsgSignaturePOP verifies a signature-style POPOSigningKey
// proof of possession on a bare CRMF CertReqMsg (as carried by a crmf-der
// signing-request artifact). It returns nil when the popo field is absent or
// uses a non-signature style — whether raVerified or a challenge/response
// POP is acceptable is the caller's policy decision, since those styles are
// attested or completed by the submitting protocol layer rather than
// verified here.
func VerifyCertReqMsgSignaturePOP(msg crmf.CertReqMsg) error {
	popo := msg.Popo
	if popo.Class != asn1.ClassContextSpecific || popo.Tag != 1 {
		return nil
	}
	if len(popo.Bytes) == 0 {
		return popFailed("CRMF signature POP has no content", ErrPOPFailed)
	}
	der, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence,
		IsCompound: true, Bytes: popo.Bytes,
	})
	if err != nil {
		return errInvalid("re-encoding CRMF POPOSigningKey", err)
	}
	var psk POPOSigningKey
	if _, err := asn1.Unmarshal(der, &psk); err != nil {
		return errInvalid("unmarshaling POPOSigningKey", err)
	}
	return verifyPOPOSignature(msg, psk)
}

// VerifyTaggedRequestPOP performs proof-of-possession verification for a
// single tagged request. For PKCS #10 requests it verifies the CSR signature;
// for CRMF requests it verifies signature-style POPOSigningKey proofs and
// reports ErrPOPRequired for challenge/response and encrypted POP styles.
//
// raVerified reports whether the caller has already verified
// proof-of-possession out-of-band (for example a verified CMS envelope
// signature or an authenticated transport) — it satisfies raVerified-style
// CRMF POP. The identity proof controls do NOT qualify: they prove message
// origination via a shared-secret MAC, not key possession (RFC 10002
// Section 6.3).
func (r *Request) VerifyTaggedRequestPOP(tr *TaggedRequest, raVerified bool) error {
	switch tr.Kind {
	case 0:
		csr, err := ParseCertificateRequest(tr.Request)
		if err != nil {
			return err
		}
		if err := csr.CheckSignature(); err != nil {
			return popFailed("PKCS #10 signature verification failed", err)
		}
		return nil
	case 1:
		msg, err := ParseCertReqMsg(tr.Request)
		if err != nil {
			return errInvalid("unmarshaling CRMF CertReqMsg", err)
		}
		return verifyCRMFPOP(msg, raVerified)
	default:
		return nil
	}
}

// verifyCRMFPOP validates the popo field of a CertReqMsg.
func verifyCRMFPOP(msg crmf.CertReqMsg, raVerified bool) error {
	popo := msg.Popo
	// Tolerate encoders that emit an empty OCTET STRING placeholder for an
	// absent popo CHOICE.
	absent := len(popo.FullBytes) == 0 ||
		(popo.Class == asn1.ClassUniversal && popo.Tag == asn1.TagOctetString && len(popo.Bytes) == 0)
	if absent {
		if raVerified {
			return nil
		}
		return popRequired("CRMF request has no POP field")
	}
	if popo.Class != asn1.ClassContextSpecific {
		return errInvalidf("CRMF popo has unexpected class %d", popo.Class)
	}
	switch popo.Tag {
	case 0: // raVerified [0] NULL
		if raVerified {
			return nil
		}
		return popRequired("CRMF POP is raVerified but no outer POP proof is present")
	case 1: // signature [1] IMPLICIT POPOSigningKey
		return VerifyCertReqMsgSignaturePOP(msg)
	case 2, 3: // keyEncipherment / keyAgreement POPOPrivKey
		var inner asn1.RawValue
		if _, err := asn1.Unmarshal(popo.Bytes, &inner); err != nil {
			return errInvalid("unmarshaling POPOPrivKey", err)
		}
		if inner.Class == asn1.ClassContextSpecific && inner.Tag == 1 {
			return popRequired("CRMF POP uses subsequentMessage challenge/response")
		}
		return popRequired("CRMF POP uses encrypted key material (thisMessage/dhMAC); provide cmcDecryptedPOP")
	default:
		return errInvalidf("unsupported CRMF popo alternative %d", popo.Tag)
	}
}

// verifyPOPOSignature verifies a CRMF signature POP. When poposkInput is
// absent the signature covers the DER-encoded certReq; when present it covers
// the DER-encoded POPOSigningKeyInput, per RFC 4211 Section 5.2. The
// publicKeyMacValue inside poposkInput is not re-validated — the signature
// under the certified key already proves possession.
func verifyPOPOSignature(msg crmf.CertReqMsg, psk POPOSigningKey) error {
	pubDER, err := asn1.Marshal(msg.CertReq.CertTemplate.PublicKey)
	if err != nil {
		return err
	}
	pub, err := x509.ParsePKIXPublicKey(pubDER)
	if err != nil {
		return errInvalid("unmarshaling CRMF public key", err)
	}
	var input asn1.RawValue
	if len(psk.PoposkInput.FullBytes) > 0 {
		input = psk.PoposkInput
	}
	signed, err := crmf.SignatureInput(msg.RawCertReqDER, input)
	if err != nil {
		return errInvalid("CRMF signature input", err)
	}
	return verifySignature(psk.AlgorithmIdentifier, signed, psk.Signature.RightAlign(), pub)
}

// verifySignature verifies signature over data using the algorithm identifier
// and public key. Algorithm resolution is delegated to the shared
// pkiutil.SigAlgFromAlgID table and verification to CheckSignature, which
// covers the full algorithm set this toolchain supports (including
// post-quantum signatures such as ML-DSA and SLH-DSA).
func verifySignature(alg pkix.AlgorithmIdentifier, data, signature []byte, pub crypto.PublicKey) error {
	sa, err := pkiutil.SigAlgFromAlgID(alg.Algorithm, &alg.Parameters)
	if err != nil {
		return errInvalid("resolving POP signature algorithm", err)
	}
	if err := pkiutil.VerifySignature(pub, sa, data, signature); err != nil {
		return popFailed("signature verification failed", err)
	}
	return nil
}

// ParseCertificateRequest parses a DER-encoded PKCS #10 certification
// request, tolerating the non-standard encodings Microsoft produces
// (present-but-empty public key algorithm parameters, non-SET attribute
// collections, etc.) and recovering Microsoft-specific attributes into
// CertificateRequest.Attributes.
func ParseCertificateRequest(der []byte) (*x509.CertificateRequest, error) {
	return parseMicrosoftCSR(der)
}

// ParseCertReqMsg decodes a single DER-encoded CRMF CertReqMsg, preserving
// the raw certReq bytes needed for POP signature verification.
func ParseCertReqMsg(der []byte) (crmf.CertReqMsg, error) {
	seq, err := asn1.Marshal([]asn1.RawValue{{FullBytes: der}})
	if err != nil {
		return crmf.CertReqMsg{}, err
	}
	msgs, err := crmf.UnmarshalCertReqMessagesWithRaw(seq)
	if err != nil {
		return crmf.CertReqMsg{}, err
	}
	if len(msgs) != 1 {
		return crmf.CertReqMsg{}, errInvalidf("expected 1 CRMF request, got %d", len(msgs))
	}
	return msgs[0], nil
}
