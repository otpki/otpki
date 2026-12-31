package cmc

import (
	"context"
	"crypto"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/oids"
)

// Backend is the narrow service surface a CMC server dispatches controls
// onto. Protocol runtimes (EST /fullcmc, MSAE/WSTEP) adapt their enrollment,
// certificate store, CRL, and revocation services to it.
//
// All methods map errors to CMC status: returning a *StatusError preserves
// its status/failInfo in the response; any other error becomes
// internalCAError. A backend that does not support an operation should return
// a *StatusError with StatusNoSupport.
type Backend interface {
	// IssueCertificate enrolls one tagged certification request and returns
	// the issued certificate DER. A pended enrollment is reported with a
	// *StatusError carrying StatusPending and PendInfo.
	IssueCertificate(ctx context.Context, req *Request, tr *TaggedRequest) ([]byte, error)
	// LookupCertificate resolves a cmcGetCert control: issuerNameDER is the
	// DER encoding of the control's issuerName GeneralName (typically a [4]
	// EXPLICIT directoryName). A miss should return a *StatusError with
	// failInfo badCertId.
	LookupCertificate(ctx context.Context, issuerNameDER []byte, serialNumber *big.Int) ([]byte, error)
	// LookupCRL resolves a cmcGetCRL control: issuerNameDER is the DER
	// encoding of the control's issuerName. at is nil when the control has
	// no time field; reasons is nil when no reasonFlags were supplied. A
	// miss should return a *StatusError with failInfo badCertId or
	// badRequest for unsupported selectors.
	LookupCRL(ctx context.Context, issuerNameDER []byte, at *time.Time, reasons *asn1.BitString) ([]byte, error)
	// RevokeCertificate performs an authorized revocation for a
	// cmcRevokeRequest control.
	RevokeCertificate(ctx context.Context, params *RevocationParams) error
	// QueryPending returns the state of a previously pended request
	// identified by pendToken.
	QueryPending(ctx context.Context, pendToken []byte) (*PendingResult, error)
	// ConfirmCertificateAcceptance records client acceptance of a previously
	// issued certificate (RFC 10002 Section 6.15).
	ConfirmCertificateAcceptance(ctx context.Context, issuerNameDER []byte, serialNumber *big.Int) error
}

// PendingResult reports the state of a pended enrollment for QueryPending.
type PendingResult struct {
	// Pending reports the request is still awaiting a decision; ReturnTime is
	// the suggested polling time echoed in the response pendInfo.
	Pending    bool
	ReturnTime time.Time
	// CertDER is the issued certificate when the pended request completed.
	CertDER []byte
}

// RevocationParams carries the decoded cmcRevokeRequest fields to the
// backend.
type RevocationParams struct {
	// IssuerName is the DER encoding of the target certificate's issuer Name.
	IssuerName []byte
	// SerialNumber is the target certificate's serial number.
	SerialNumber *big.Int
	// Reason is the CRLReason enumerated value.
	Reason int
	// InvalidityDate is nil when the control supplied no invalidityDate.
	InvalidityDate *time.Time
	// SharedSecret is the optional sharedSecret value. The server does not
	// authenticate it; authorization is the backend's responsibility.
	SharedSecret []byte
	Comment      string
	// SignerCertificates are the verified CMS envelope signer certificates
	// when the request was signed (nil otherwise). Backends use them to
	// authorize revocation by the certificate's owner or a trusted RA.
	SignerCertificates []*x509.Certificate
}

// Server dispatches a parsed CMC request onto a Backend and produces the CMC
// response. It handles the service-level controls (queryPending, getCert,
// getCRL, revokeRequest, confirmCertAcceptance, dataReturn), routes tagged
// certification requests to backend enrollment, echoes transaction ID and
// nonces, and rejects controls that are neither supported nor marked as
// processed by an upstream RA (RFC 10002 Section 6.19).
type Server struct {
	// Backend receives the dispatched operations. Required.
	Backend Backend

	// Signer and SignerCert sign the Full PKI Response; SignerChain carries
	// the signer's issuing chain. Full responses require a configured signer.
	Signer      crypto.Signer
	SignerCert  *x509.Certificate
	SignerChain []*x509.Certificate

	// VerifyEnvelope requires the request's CMS SignedData signature to
	// verify. TrustRoots constrains acceptable signer chains: nil verifies
	// the cryptographic signature only. The verified signer certificates are
	// passed to RevokeCertificate for authorization.
	VerifyEnvelope bool
	TrustRoots     *x509.CertPool

	// MACKey authenticates a CMS AuthenticatedData envelope's MAC (RFC 5652
	// Section 9.2). When set and the request arrives in AuthenticatedData,
	// the MAC must verify or the request is rejected; a verified MAC counts
	// as envelope authentication for cmcControlProcessed handling, like a
	// verified signature. This is the shared key the caller resolved for the
	// sender — the server does not unwrap RecipientInfos.
	MACKey []byte

	// AdditionalControls lists request control OIDs the deployment handles
	// outside the dispatcher (or deliberately tolerates); they count as
	// supported for unhandled-control rejection.
	AdditionalControls []asn1.ObjectIdentifier
}

// serverResponseBuilder emits V2 status controls while preserving the V1
// ResponseBuilder methods for WSTEP interoperability.
type serverResponseBuilder struct{ *ResponseBuilder }

func (b *serverResponseBuilder) AddStatus(status CMCStatus, bodyList []BodyPartID, message string, fail *CMCFailInfo, pending *PendInfo) error {
	return b.AddStatusV2At(0, status, bodyList, message, fail, pending)
}

func (b *serverResponseBuilder) AddSuccess(bodyList ...BodyPartID) error {
	return b.AddStatus(StatusSuccess, bodyList, "", nil, nil)
}

func (b *serverResponseBuilder) AddPending(token []byte, returnTime time.Time, message string, bodyList ...BodyPartID) error {
	return b.AddStatus(StatusPending, bodyList, message, nil, &PendInfo{PendToken: token, PendTime: returnTime.UTC()})
}

func (b *serverResponseBuilder) AddFailed(fail CMCFailInfo, bodyList []BodyPartID, message string) error {
	return b.AddStatus(StatusFailed, bodyList, message, &fail, nil)
}

// Respond processes a Full PKI Request and returns the DER encoding of the
// response: a Simple PKI Response when a successful request returns only
// certificates (or successful getCert/getCRL objects), otherwise a Full PKI Response
// wrapped in SignedData.
func (s *Server) Respond(ctx context.Context, der []byte) ([]byte, error) {
	req, err := ParseRequest(der)
	if err != nil {
		return s.respondFailure(nil, err)
	}
	if s.Backend == nil {
		return s.respondFailure(req, errors.New("cmc: server has no backend"))
	}

	var signerCerts []*x509.Certificate
	authenticated := false
	if s.VerifyEnvelope {
		signerCerts, err = req.VerifyEnvelopeSignatures(s.TrustRoots)
		if err != nil {
			return s.respondFailure(req, err)
		}
		// A signature by an unissued request key proves possession, not the
		// sender's identity or RA authorization.
		authenticated = len(signerCerts) > 0
	}
	if len(s.MACKey) > 0 && req.Authenticated != nil {
		if err := req.VerifyAuthenticatedDataMAC(s.MACKey); err != nil {
			return s.respondFailure(req, err)
		}
		authenticated = true
	}

	base, err := NewResponseBuilder(req)
	if err != nil {
		return s.respondFailure(req, err)
	}
	b := &serverResponseBuilder{base}

	var certs [][]byte
	var crls [][]byte
	failed := false

	record := func(err error, bodyList []BodyPartID, ok func()) {
		if err == nil {
			ok()
			return
		}
		se, isSE := AsStatusError(err)
		if !isSE {
			se = &StatusError{Status: StatusFailed, FailInfo: FailInternalCAError, Message: err.Error()}
		}
		list := bodyList
		if len(se.BodyList) > 0 {
			list = se.BodyList
		}
		b.controls = append(b.controls, se.Controls...)
		switch {
		case se.Status == StatusPending && se.PendInfo != nil:
			_ = b.AddPending(se.PendInfo.PendToken, se.PendInfo.PendTime, se.Message, list...)
		case se.Status == StatusPOPRequired || se.Status == StatusConfirmRequired:
			// Challenge/response statuses are not failures; the response
			// carries the status plus any challenge controls.
			_ = b.AddStatus(se.Status, list, se.Message, nil, nil)
			failed = true // Full response is required to carry this status.
			return
		case se.Status == StatusNoSupport:
			_ = b.AddStatus(StatusNoSupport, list, se.Message, nil, nil)
		default:
			_ = b.AddFailed(se.FailInfo, list, se.Message)
		}
		failed = true
	}

	// cmcQueryPending — poll a previously pended request.
	tok, hasQueryPending, qerr := req.QueryPending()
	for _, a := range req.ControlsByType(oids.OidCMCQueryPending) {
		bpids := []BodyPartID{a.BodyPartID}
		if qerr != nil || !hasQueryPending {
			failed = true
			_ = b.AddFailed(FailBadRequest, bpids, "unmarshaling cmcQueryPending")
			continue
		}
		res, err := s.Backend.QueryPending(ctx, tok)
		record(err, bpids, func() {
			switch {
			case res == nil:
				failed = true
				_ = b.AddFailed(FailInternalCAError, bpids, "pending status returned no result")
			case res.Pending:
				_ = b.AddPending(tok, res.ReturnTime, "", bpids...)
			case len(res.CertDER) > 0:
				certs = append(certs, res.CertDER)
				_ = b.AddSuccess(bpids...)
			default:
				failed = true
				_ = b.AddFailed(FailBadRequest, bpids, "pending request completed without a certificate")
			}
		})
	}

	// cmcGetCert — fetch certificates into the response certificate bag.
	for _, a := range req.ControlsByType(oids.OidCMCGetCert) {
		for _, v := range a.Values() {
			gc, err := decodeGetCert(v)
			if err != nil {
				failed = true
				_ = b.AddFailed(FailBadRequest, []BodyPartID{a.BodyPartID}, "unmarshaling cmcGetCert")
				continue
			}
			certDER, err := s.Backend.LookupCertificate(ctx, gc.IssuerName.FullBytes, gc.SerialNumber)
			record(err, []BodyPartID{a.BodyPartID}, func() {
				if len(certDER) == 0 {
					failed = true
					_ = b.AddFailed(FailInternalCAError, []BodyPartID{a.BodyPartID}, "lookup returned no certificate")
					return
				}
				certs = append(certs, certDER)
				_ = b.AddSuccess(a.BodyPartID)
			})
		}
	}

	// cmcGetCRL — fetch revocation lists into the response crls field.
	for _, a := range req.ControlsByType(oids.OidCMCGetCRL) {
		for _, v := range a.Values() {
			gc, err := decodeGetCRL(v)
			if err != nil {
				failed = true
				_ = b.AddFailed(FailBadRequest, []BodyPartID{a.BodyPartID}, "unmarshaling cmcGetCRL")
				continue
			}
			var at *time.Time
			if !gc.Time.IsZero() {
				t := gc.Time
				at = &t
			}
			var reasons *asn1.BitString
			if len(gc.Reasons.Bytes) > 0 {
				r := gc.Reasons
				reasons = &r
			}
			crlDER, err := s.Backend.LookupCRL(ctx, gc.IssuerName.FullBytes, at, reasons)
			record(err, []BodyPartID{a.BodyPartID}, func() {
				if err := b.AddCRL(crlDER); err != nil {
					failed = true
					_ = b.AddFailed(FailInternalCAError, []BodyPartID{a.BodyPartID}, err.Error())
					return
				}
				crls = append(crls, crlDER)
				_ = b.AddSuccess(a.BodyPartID)
			})
		}
	}

	// cmcRevokeRequest — authorized revocation.
	for _, a := range req.ControlsByType(oids.OidCMCRevokeRequest) {
		for _, v := range a.Values() {
			rr, err := decodeRevokeRequest(v)
			if err != nil {
				failed = true
				_ = b.AddFailed(FailBadRequest, []BodyPartID{a.BodyPartID}, "unmarshaling cmcRevokeRequest")
				continue
			}
			params := &RevocationParams{
				IssuerName:         rr.IssuerName.FullBytes,
				SerialNumber:       rr.SerialNumber,
				Reason:             int(rr.Reason),
				SharedSecret:       rr.SharedSecret,
				Comment:            rr.Comment,
				SignerCertificates: signerCerts,
			}
			if !rr.InvalidityDate.IsZero() {
				t := rr.InvalidityDate
				params.InvalidityDate = &t
			}
			record(s.Backend.RevokeCertificate(ctx, params), []BodyPartID{a.BodyPartID}, func() {
				_ = b.AddSuccess(a.BodyPartID)
			})
		}
	}

	// cmcConfirmCertAcceptance — record client acceptance.
	for _, a := range req.ControlsByType(oids.OidCMCConfirmCertAcceptance) {
		for _, v := range a.Values() {
			id, err := decodeIssuerAndSerial(v)
			if err != nil {
				failed = true
				_ = b.AddFailed(FailBadRequest, []BodyPartID{a.BodyPartID}, "unmarshaling cmcConfirmCertAcceptance")
				continue
			}
			record(s.Backend.ConfirmCertificateAcceptance(ctx, id.IssuerName.FullBytes, id.SerialNumber),
				[]BodyPartID{a.BodyPartID}, func() { _ = b.AddSuccess(a.BodyPartID) })
		}
	}

	// cmcDataReturn — echo opaque values back to the client (RFC 10002
	// Section 6.5.4).
	for _, a := range req.ControlsByType(oids.OidCMCDataReturn) {
		for _, v := range a.Values() {
			b.AddAttribute(a.BodyPartID, oids.OidCMCDataReturn, v)
			_ = b.AddSuccess(a.BodyPartID)
		}
	}

	// reqSequence — enrollment via the backend.
	for _, tr := range req.Requests {
		certDER, err := s.Backend.IssueCertificate(ctx, req, tr)
		record(err, []BodyPartID{tr.BodyPartID}, func() {
			if len(certDER) == 0 {
				failed = true
				_ = b.AddFailed(FailInternalCAError, []BodyPartID{tr.BodyPartID}, "enrollment returned no certificate")
				return
			}
			certs = append(certs, certDER)
			_ = b.AddSuccess(tr.BodyPartID)
		})
	}

	// Reject controls that are neither supported nor marked processed by an
	// upstream RA rather than silently ignoring them (RFC 10002 6.19). The
	// processed marks are trusted only when the envelope authenticated —
	// reaching this point means a required signature or MAC verified.
	unhandled, uerr := req.UnhandledControls(s.supportedControl, authenticated)
	if uerr != nil {
		failed = true
		_ = b.AddFailed(FailBadRequest, nil, uerr.Error())
	}
	for _, a := range unhandled {
		failed = true
		_ = b.AddFailed(FailBadRequest, []BodyPartID{a.BodyPartID}, "unsupported control "+a.AttrType.String())
	}

	if s.simpleResponseEligible(req, certs, crls, failed) {
		return BuildSimpleResponse(certs, crls)
	}

	if s.Signer == nil || s.SignerCert == nil {
		return nil, errors.New("cmc: Full PKI Response requires a response signer and certificate")
	}
	var extraCerts []*x509.Certificate
	for _, der := range certs {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errInvalid("parsing issued/looked-up certificate for response", err)
		}
		extraCerts = append(extraCerts, cert)
	}
	return b.BuildSignedData(s.Signer, s.SignerCert, s.SignerChain, extraCerts...)
}

// respondFailure builds a Full PKI Response carrying only a failed status.
func (s *Server) respondFailure(req *Request, err error) ([]byte, error) {
	se, isSE := AsStatusError(err)
	if !isSE {
		se = &StatusError{Status: StatusFailed, FailInfo: FailInternalCAError, Message: err.Error()}
	}
	base, berr := NewResponseBuilder(req)
	if berr != nil {
		base = &ResponseBuilder{}
	}
	b := &serverResponseBuilder{base}
	b.controls = append(b.controls, se.Controls...)
	_ = b.AddFailed(se.FailInfo, se.BodyList, se.Message)
	if s.Signer == nil || s.SignerCert == nil {
		return nil, errors.New("cmc: Full PKI Response requires a response signer and certificate")
	}
	return b.BuildSignedData(s.Signer, s.SignerCert, s.SignerChain)
}

// simpleResponseEligible reports whether the request qualifies for a Simple
// PKI Response: successful enrollment returning only certificates, or a
// successful request containing only getCert/getCRL controls.
func (s *Server) simpleResponseEligible(req *Request, certs, crls [][]byte, failed bool) bool {
	if failed || (len(certs) == 0 && len(crls) == 0) {
		return false
	}
	if len(req.PKIData.ReqSequence) > 0 {
		return len(req.PKIData.ControlSequence) == 0 && len(crls) == 0
	}
	for _, a := range req.PKIData.ControlSequence {
		if !a.AttrType.Equal(oids.OidCMCGetCert) && !a.AttrType.Equal(oids.OidCMCGetCRL) {
			return false
		}
	}
	return len(req.PKIData.ControlSequence) > 0
}

// supportedControl reports whether a control OID is processed (or
// deliberately tolerated) by the server.
func (s *Server) supportedControl(oid asn1.ObjectIdentifier) bool {
	for _, extra := range s.AdditionalControls {
		if extra.Equal(oid) {
			return true
		}
	}
	return slices.ContainsFunc(supportedControlOIDs, oid.Equal)
}

// supportedControlOIDs are the request control OIDs the server understands:
// the service-level controls it dispatches plus the informational,
// enrollment-flow, and POP controls consumed by enrollment backends.
var supportedControlOIDs = []asn1.ObjectIdentifier{
	oids.OidCMCStatusInfo,     // nested status markup
	oids.OidCMCIdentification, // informational
	oids.OidCMCIdentityProof,  // verified by the issuance path
	oids.OidCMCIdentityProofV2,
	oids.OidCMCDataReturn,    // echoed in the response
	oids.OidCMCTransactionID, // echoed in the response
	oids.OidCMCSenderNonce,   // echoed as cmcRecipientNonce
	oids.OidCMCRecipientNonce,
	oids.OidCMCAddExtensions, // applied by the issuance path under policy
	oids.OidCMCEncryptedPOP,  // challenge-side control
	oids.OidCMCDecryptedPOP,  // verified by the issuance path
	oids.OidCMCGetCert,
	oids.OidCMCGetCRL,
	oids.OidCMCRevokeRequest,
	oids.OidCMCRegInfo,      // opaque client metadata
	oids.OidCMCResponseInfo, // informational
	oids.OidCMCQueryPending,
	oids.OidCMCConfirmCertAcceptance,
	oids.OidCMCControlProcessed,
	oids.OidCMCModCertTemplate, // applied by the issuance path under policy
	oids.OidCMCPopLinkWitness,  // verified by the issuance path
	oids.OidCMCResponseBody,    // nested response markup
}
