package x509

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"

	stdx509 "github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/oids"
	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	"github.com/otpki/otpki/plugins/certificateauthority/x509/cmc"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
)

// parseCMCRequestArtifact parses a cmc-der signing request artifact: a CMS
// SignedData or AuthenticatedData carrying an id-cct-PKIData Full PKI
// Request, or a bare DER PKIData.
//
// It returns the parsed request and the embedded certification requests
// converted to *x509.CertificateRequest values (PKCS#10 requests are parsed
// directly; CRMF CertReqMsg requests are converted to the synthetic CSR form
// used by the crmf-der path). PKCS#10 signature verification and POP checks
// are left to IssueCertificate / EndEntityIdentityFromSigningRequest.
func parseCMCRequestArtifact(artifact *certificateauthorityv1.CertificateAuthorityArtifact) (*cmc.Request, []*stdx509.CertificateRequest, error) {
	if artifact == nil || artifact.GetFormat() != FormatRequestCMCDER {
		return nil, nil, x509Err.Base().Errorf("x509 CMC signing request artifact is required")
	}
	req, err := cmc.ParseRequest(artifact.GetData())
	if err != nil {
		return nil, nil, x509Err.Base().Wrapf(err, "parse CMC request")
	}
	if len(req.Requests) == 0 {
		return nil, nil, x509Err.Base().Errorf("CMC request has no certification requests")
	}
	csrs := make([]*stdx509.CertificateRequest, 0, len(req.Requests))
	for _, tr := range req.Requests {
		csr, err := taggedRequestToCSR(tr)
		if err != nil {
			return nil, nil, err
		}
		csrs = append(csrs, csr)
	}
	return req, csrs, nil
}

// taggedRequestToCSR converts one TaggedRequest to a certificate request.
func taggedRequestToCSR(tr *cmc.TaggedRequest) (*stdx509.CertificateRequest, error) {
	switch tr.Kind {
	case 0:
		csr, err := cmc.ParseCertificateRequest(tr.Request)
		if err != nil {
			return nil, x509Err.Base().Wrapf(err, "parse CMC PKCS#10 request (bodyPartID %d)", tr.BodyPartID)
		}
		return csr, nil
	case 1:
		msg, err := cmc.ParseCertReqMsg(tr.Request)
		if err != nil {
			return nil, x509Err.Base().Wrapf(err, "parse CMC CRMF request (bodyPartID %d)", tr.BodyPartID)
		}
		return certReqMsgToCSR(msg)
	default:
		return nil, x509Err.Base().Errorf("unsupported CMC tagged request type %d", tr.Kind)
	}
}

// CertificateRequestFromCMCTaggedRequest returns the identity and public-key
// view used by the X.509 issuer. It does not authenticate the CMC envelope or
// verify proof of possession; protocol callers must do both before enrollment.
func CertificateRequestFromCMCTaggedRequest(tr *cmc.TaggedRequest) (*stdx509.CertificateRequest, error) {
	if tr == nil {
		return nil, x509Err.Base().Errorf("CMC tagged request is required")
	}
	return taggedRequestToCSR(tr)
}

// verifyCMCRequestPOP performs the CMC proof-of-possession checks the x509
// provider can complete locally. PKCS#10 tagged requests are covered by the
// CSR signature check in IssueCertificate; CRMF requests are checked here.
//
// The cmcIdentityProof/cmcIdentityProofV2 controls are Proof-of-Identity
// only — a shared-secret MAC over the request — and do not establish key
// possession, so they never satisfy a request's POP requirement. This
// provider has no shared-secret store, so a supplied proof cannot be
// verified and is rejected with badIdentity.
func verifyCMCRequestPOP(req *cmc.Request) error {
	if err := req.VerifyIdentityProof(nil); err != nil {
		return x509Err.Base().Wrapf(err, "verify CMC identity proof")
	}
	if err := req.VerifyIdentityProofV2(nil); err != nil {
		return x509Err.Base().Wrapf(err, "verify CMC identity proof v2")
	}
	for i, tr := range req.Requests {
		if tr.Kind == 0 {
			// PKCS#10: the CSR signature check in IssueCertificate covers POP.
			continue
		}
		// raVerified=false: CRMF's raVerified POP asserts an out-of-band
		// verification this path has not performed.
		if err := req.VerifyTaggedRequestPOP(tr, false); err != nil {
			return x509Err.Base().Wrapf(err, "verify CMC request %d proof of possession", i)
		}
	}
	return nil
}

// applyCMCRequestControls applies the RA-oriented cmcAddExtensions and
// cmcModCertTemplate controls to the certificate request before profile
// resolution (RFC 10002 Sections 6.5.1 and 6.5.2). Requested changes are
// layered onto the CSR's extension/subject view — the original signed bytes
// are never modified — and gated by the same profile flags that govern CSR
// overrides: extensions follow their override flags and the OID allow/deny
// list; subject changes require AllowCsrSubjectDnOverride.
// Requests the profile does not permit are rejected with failInfo
// unsupportedExt, per the RFC.
//
// Controls already processed by an upstream RA (marked by a
// cmcControlProcessed control, RFC 10002 Section 6.19) are skipped. Honoring
// the mark without envelope authentication is fail-safe in this direction:
// the requester can only suppress changes it asked for, never grant itself
// extensions or subject changes the profile forbids. (The strict
// unhandled-control rejection in cmc.Server is the path that gates the mark
// on a verified envelope.)
//
// csr must correspond to target, the TaggedRequest being issued (the provider
// issues exactly one request per message).
func applyCMCRequestControls(req *cmc.Request, target *cmc.TaggedRequest, csr *stdx509.CertificateRequest, profileCfg *x509v1.CertificateProfileConfig) error {
	processed, err := req.ProcessedControlIDs()
	if err != nil {
		return x509Err.Base().Wrapf(err, "decode CMC controlProcessed controls")
	}
	var extensions []cmc.AddExtensions
	for _, attr := range req.ControlsByType(oids.OidCMCAddExtensions) {
		if processed[attr.BodyPartID] {
			continue
		}
		for _, v := range attr.Values() {
			var ae cmc.AddExtensions
			if _, err := asn1.Unmarshal(v, &ae); err != nil {
				return x509Err.Base().Wrapf(err, "unmarshaling cmcAddExtensions")
			}
			extensions = append(extensions, ae)
		}
	}
	var mods []cmc.ModCertTemplate
	for _, attr := range req.ControlsByType(oids.OidCMCModCertTemplate) {
		if processed[attr.BodyPartID] {
			continue
		}
		for _, v := range attr.Values() {
			m, err := cmc.DecodeModCertTemplate(v)
			if err != nil {
				return x509Err.Base().Wrapf(err, "unmarshaling cmcModCertTemplate")
			}
			mods = append(mods, m)
		}
	}
	if len(extensions) == 0 && len(mods) == 0 {
		return nil
	}

	referenced := func(ref cmc.BodyPartID) bool { return ref == target.BodyPartID }

	for _, ae := range extensions {
		// pkiDataReference identifies the enclosing PKIData; only the
		// top-level body (0) is valid for a non-nested request.
		if ae.PkiDataReference != 0 {
			return cmcControlError(cmc.FailBadRequest, "cmcAddExtensions references a nested PKIData, which is not supported")
		}
		for _, ref := range ae.CertReferences {
			if !referenced(ref) {
				return cmcControlError(cmc.FailBadRequest, "cmcAddExtensions references unknown body part %d", ref)
			}
			for _, ext := range ae.Extensions {
				if extensionPresent(csr.Extensions, ext.Id) {
					return cmcControlError(cmc.FailBadRequest, "cmcAddExtensions conflicts with request extension %s", ext.Id)
				}
				if !CSRExtensionPermitted(ext.Id, profileCfg) {
					return cmcControlError(cmc.FailUnsupportedExt, "cmcAddExtensions extension %s not permitted by the certificate profile", ext.Id)
				}
				csr.Extensions = append(csr.Extensions, ext)
			}
		}
	}

	for _, m := range mods {
		// pkiDataReference is a BodyPartPath; an empty or single-element path
		// selects the top-level PKIData.
		if len(m.PkiDataReference) > 1 {
			return cmcControlError(cmc.FailBadRequest, "cmcModCertTemplate references a nested PKIData, which is not supported")
		}
		for _, ref := range m.CertReferences {
			if !referenced(ref) {
				return cmcControlError(cmc.FailBadRequest, "cmcModCertTemplate references unknown body part %d", ref)
			}
		}
		if err := applyModCertTemplate(m, csr, profileCfg); err != nil {
			return err
		}
	}
	return nil
}

// applyModCertTemplate decodes the modCertTemplate certTemplate and applies
// the subject and extension changes. CA-owned fields (issuer, serial number,
// validity, signing algorithm, public key, unique identifiers) are never
// honored; their presence fails with unsupportedExt.
func applyModCertTemplate(m cmc.ModCertTemplate, csr *stdx509.CertificateRequest, profileCfg *x509v1.CertificateProfileConfig) error {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(m.CertTemplate.FullBytes, &seq); err != nil || !seq.IsCompound {
		return cmcControlError(cmc.FailBadRequest, "unmarshaling cmcModCertTemplate certTemplate")
	}
	// CertTemplate fields are context-tagged IMPLICIT (RFC 4211): [5] subject
	// Name, [9] extensions. Everything else is CA-owned.
	replace := m.ReplaceEnabled()
	contents := seq.Bytes
	for len(contents) > 0 {
		var field asn1.RawValue
		var err error
		contents, err = asn1.Unmarshal(contents, &field)
		if err != nil {
			return cmcControlError(cmc.FailBadRequest, "unmarshaling cmcModCertTemplate certTemplate")
		}
		if field.Class != asn1.ClassContextSpecific {
			return cmcControlError(cmc.FailBadRequest, "cmcModCertTemplate certTemplate has non-context field %d", field.Tag)
		}
		switch field.Tag {
		case 5:
			if !profileCfg.GetAllowCsrSubjectDnOverride() {
				return cmcControlError(cmc.FailUnsupportedExt, "cmcModCertTemplate subject change not permitted by the certificate profile")
			}
			if !replace {
				csr.Subject = pkix.Name{}
				continue
			}
			subject, err := subjectFromCMCTemplateField(field)
			if err != nil {
				return err
			}
			csr.Subject = subject
		case 9:
			rest := field.Bytes
			for len(rest) > 0 {
				var ext pkix.Extension
				var err error
				rest, err = asn1.Unmarshal(rest, &ext)
				if err != nil {
					return cmcControlError(cmc.FailBadRequest, "unmarshaling cmcModCertTemplate extension")
				}
				if !CSRExtensionPermitted(ext.Id, profileCfg) {
					return cmcControlError(cmc.FailUnsupportedExt, "cmcModCertTemplate extension %s not permitted by the certificate profile", ext.Id)
				}
				csr.Extensions = removeExtension(csr.Extensions, ext.Id)
				if replace {
					csr.Extensions = append(csr.Extensions, ext)
				}
			}
		default:
			return cmcControlError(cmc.FailUnsupportedExt, "cmcModCertTemplate field %d is CA-owned and cannot be modified", field.Tag)
		}
	}
	return nil
}

// subjectFromCMCTemplateField decodes a CertTemplate subject [5] field. Name
// is a CHOICE, so the correct encoding is EXPLICIT ([5] wrapping the inner
// Name SEQUENCE) — matching the CRMF path in certReqMsgToCSR — but some
// senders emit the IMPLICIT form (the RDNSequence contents directly); both
// are accepted.
func subjectFromCMCTemplateField(field asn1.RawValue) (pkix.Name, error) {
	var subject pkix.Name
	rdnsDER := field.Bytes
	if len(rdnsDER) == 0 || rdnsDER[0] != 0x30 {
		// IMPLICIT form: contents are the RDNSequence contents without the
		// SEQUENCE wrapper.
		var err error
		if rdnsDER, err = asn1.Marshal(asn1.RawValue{
			Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: field.Bytes,
		}); err != nil {
			return subject, cmcControlError(cmc.FailBadRequest, "re-encoding cmcModCertTemplate subject")
		}
	}
	var rdns pkix.RDNSequence
	if _, err := asn1.Unmarshal(rdnsDER, &rdns); err != nil {
		return subject, cmcControlError(cmc.FailBadRequest, "unmarshaling cmcModCertTemplate subject")
	}
	subject.FillFromRDNSequence(&rdns)
	return subject, nil
}

// extensionPresent reports whether exts already contains an extension with
// the given OID.
func extensionPresent(exts []pkix.Extension, oid asn1.ObjectIdentifier) bool {
	for _, e := range exts {
		if e.Id.Equal(oid) {
			return true
		}
	}
	return false
}

// removeExtension drops every extension with the given OID.
func removeExtension(exts []pkix.Extension, oid asn1.ObjectIdentifier) []pkix.Extension {
	out := exts[:0]
	for _, e := range exts {
		if !e.Id.Equal(oid) {
			out = append(out, e)
		}
	}
	return out
}

func cmcControlError(fail cmc.CMCFailInfo, format string, args ...any) error {
	return x509Err.Base().Wrapf(&cmc.StatusError{
		Status:   cmc.StatusFailed,
		FailInfo: fail,
		Message:  fmt.Sprintf(format, args...),
	}, "CMC request control rejected")
}
