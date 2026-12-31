package cmc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/oids"
	"github.com/smallstep/pkcs7"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeBackend adapts test stubs to the Server Backend interface.
type fakeBackend struct {
	issue        func(ctx context.Context, req *Request, tr *TaggedRequest) ([]byte, error)
	lookupCert   func(ctx context.Context, issuerNameDER []byte, serial *big.Int) ([]byte, error)
	lookupCRL    func(ctx context.Context, issuerNameDER []byte, at *time.Time, reasons *asn1.BitString) ([]byte, error)
	revoke       func(ctx context.Context, params *RevocationParams) error
	queryPending func(ctx context.Context, token []byte) (*PendingResult, error)
	confirm      func(ctx context.Context, issuerNameDER []byte, serial *big.Int) error
}

func (f *fakeBackend) IssueCertificate(ctx context.Context, req *Request, tr *TaggedRequest) ([]byte, error) {
	if f.issue == nil {
		return nil, &StatusError{Status: StatusNoSupport}
	}
	return f.issue(ctx, req, tr)
}

func (f *fakeBackend) LookupCertificate(ctx context.Context, issuerNameDER []byte, serial *big.Int) ([]byte, error) {
	if f.lookupCert == nil {
		return nil, &StatusError{Status: StatusNoSupport}
	}
	return f.lookupCert(ctx, issuerNameDER, serial)
}

func (f *fakeBackend) LookupCRL(ctx context.Context, issuerNameDER []byte, at *time.Time, reasons *asn1.BitString) ([]byte, error) {
	if f.lookupCRL == nil {
		return nil, &StatusError{Status: StatusNoSupport}
	}
	return f.lookupCRL(ctx, issuerNameDER, at, reasons)
}

func (f *fakeBackend) RevokeCertificate(ctx context.Context, params *RevocationParams) error {
	if f.revoke == nil {
		return &StatusError{Status: StatusNoSupport}
	}
	return f.revoke(ctx, params)
}

func (f *fakeBackend) QueryPending(ctx context.Context, token []byte) (*PendingResult, error) {
	if f.queryPending == nil {
		return nil, &StatusError{Status: StatusNoSupport}
	}
	return f.queryPending(ctx, token)
}

func (f *fakeBackend) ConfirmCertificateAcceptance(ctx context.Context, issuerNameDER []byte, serial *big.Int) error {
	if f.confirm == nil {
		return &StatusError{Status: StatusNoSupport}
	}
	return f.confirm(ctx, issuerNameDER, serial)
}

// statusInfos collects the server's mandatory V2 statuses in the shape used
// by the existing assertions. The server must not emit V1-only responses.
func statusInfos(t *testing.T, resp *Response) []CMCStatusInfo {
	t.Helper()
	require.Empty(t, resp.ControlValues(oids.OidCMCStatusInfo))
	var out []CMCStatusInfo
	for _, v := range resp.ControlValues(oids.OidCMCStatusInfoV2) {
		var v2 CMCStatusInfoV2
		_, err := asn1.Unmarshal(v, &v2)
		require.NoError(t, err)
		info := CMCStatusInfo{CMCStatus: v2.CMCStatus, StatusString: v2.StatusString, OtherInfo: v2.OtherInfo}
		for _, ref := range v2.BodyList {
			var id BodyPartID
			_, err := asn1.Unmarshal(ref.FullBytes, &id)
			require.NoError(t, err)
			info.BodyList = append(info.BodyList, id)
		}
		out = append(out, info)
	}
	return out
}

// dirName encodes a certificate's subject as a GeneralName [4] directoryName.
func dirName(t *testing.T, cert *x509.Certificate) asn1.RawValue {
	t.Helper()
	var name asn1.RawValue
	_, err := asn1.Unmarshal(cert.RawSubject, &name)
	require.NoError(t, err)
	return asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: 4,
		IsCompound: true, Bytes: name.Bytes,
	}
}

func testCRL(t *testing.T, issuerKey *ecdsa.PrivateKey, issuer *x509.Certificate, revoked ...*big.Int) []byte {
	t.Helper()
	var entries []x509.RevocationListEntry
	for _, s := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: time.Now()})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                time.Now().Add(-time.Hour),
		NextUpdate:                time.Now().Add(time.Hour),
		RevokedCertificateEntries: entries,
	}, issuer, issuerKey)
	require.NoError(t, err)
	return der
}

func testSignerKey(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(77),
		Subject:               pkix.Name{CommonName: "Response Signer"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return key, cert
}

// leafCertificate issues a test end-entity certificate under ca.
func leafCertificate(t *testing.T, cn string, caKey *ecdsa.PrivateKey, ca *x509.Certificate, serial *big.Int) ([]byte, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return der, cert
}

func TestServerGetCertSimpleResponse(t *testing.T) {
	signerKey, signerCert := testSignerKey(t)
	caKey, caCert := testSignerKey(t)
	leafDER, leaf := leafCertificate(t, "get me", caKey, caCert, big.NewInt(555))

	backend := &fakeBackend{
		lookupCert: func(_ context.Context, issuerNameDER []byte, serial *big.Int) ([]byte, error) {
			require.NotEmpty(t, issuerNameDER)
			require.Equal(t, 0, serial.Cmp(big.NewInt(555)))
			return leafDER, nil
		},
	}
	srv := &Server{Backend: backend, Signer: signerKey, SignerCert: signerCert}

	gc, err := asn1.Marshal(GetCert{
		IssuerName:   dirName(t, caCert),
		SerialNumber: leaf.SerialNumber,
	})
	require.NoError(t, err)
	reqDER := buildPKIData(t, []TaggedAttribute{
		NewAttribute(3, oids.OidCMCGetCert, gc),
	})

	out, err := srv.Respond(context.Background(), reqDER)
	require.NoError(t, err)

	// A getCert-only request yields a Simple PKI Response: an unsigned
	// degenerate SignedData carrying the certificate.
	p7, err := pkcs7.Parse(out)
	require.NoError(t, err)
	require.Empty(t, p7.Signers, "simple response must be unsigned")
	require.Len(t, p7.Certificates, 1)
	leafStd, err := leaf.ToStdX509()
	require.NoError(t, err)
	assert.True(t, p7.Certificates[0].Equal(leafStd))
}

func TestServerGetCRLSimpleResponse(t *testing.T) {
	signerKey, signerCert := testSignerKey(t)
	caKey, caCert := testSignerKey(t)
	crlDER := testCRL(t, caKey, caCert, big.NewInt(4))

	var gotTime *time.Time
	backend := &fakeBackend{
		lookupCRL: func(_ context.Context, _ []byte, at *time.Time, reasons *asn1.BitString) ([]byte, error) {
			gotTime = at
			require.Nil(t, reasons)
			return crlDER, nil
		},
	}
	srv := &Server{Backend: backend, Signer: signerKey, SignerCert: signerCert}

	when := time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)
	gc, err := asn1.Marshal(struct {
		IssuerName asn1.RawValue
		CRLName    asn1.RawValue  `asn1:"optional"`
		Time       time.Time      `asn1:"optional,generalized"`
		Reasons    asn1.BitString `asn1:"optional"`
	}{IssuerName: asn1.RawValue{FullBytes: caCert.RawSubject}, Time: when})
	require.NoError(t, err)
	reqDER := buildPKIData(t, []TaggedAttribute{NewAttribute(4, oids.OidCMCGetCRL, gc)})

	out, err := srv.Respond(context.Background(), reqDER)
	require.NoError(t, err)
	require.NotNil(t, gotTime)
	assert.Equal(t, when, *gotTime)

	p7, err := pkcs7.Parse(out)
	require.NoError(t, err)
	require.Empty(t, p7.Signers)
	require.Len(t, p7.CRLs, 1)
}

func TestServerGetCertMixedIsFullResponse(t *testing.T) {
	signerKey, signerCert := testSignerKey(t)
	caKey, caCert := testSignerKey(t)
	leafDER, leaf := leafCertificate(t, "full get", caKey, caCert, big.NewInt(9))

	backend := &fakeBackend{
		lookupCert: func(_ context.Context, _ []byte, _ *big.Int) ([]byte, error) {
			return leafDER, nil
		},
	}
	srv := &Server{Backend: backend, Signer: signerKey, SignerCert: signerCert}

	gc, err := asn1.Marshal(GetCert{IssuerName: dirName(t, caCert), SerialNumber: leaf.SerialNumber})
	require.NoError(t, err)
	reqDER := buildPKIData(t, []TaggedAttribute{
		NewAttribute(3, oids.OidCMCGetCert, gc),
		newIntAttr(t, oids.OidCMCTransactionID, 91),
	})

	out, err := srv.Respond(context.Background(), reqDER)
	require.NoError(t, err)
	resp, err := ParseResponse(out)
	require.NoError(t, err)
	require.Len(t, resp.Signers, 1, "mixed request yields a signed Full PKI Response")

	// The transaction ID is echoed and the certificate lands in the bag.
	txnVals := resp.ControlValues(oids.OidCMCTransactionID)
	require.Len(t, txnVals, 1)
	var found bool
	for _, c := range resp.Certificates {
		if c.Equal(leaf) {
			found = true
		}
	}
	assert.True(t, found, "issued/looked-up certificate in response bag")
	for _, si := range statusInfos(t, resp) {
		assert.Equal(t, StatusSuccess, si.CMCStatus)
	}
}

func TestServerQueryPending(t *testing.T) {
	signerKey, signerCert := testSignerKey(t)
	caKey, caCert := testSignerKey(t)
	leafDER, _ := leafCertificate(t, "pending", caKey, caCert, big.NewInt(11))

	var gotToken []byte
	backend := &fakeBackend{
		queryPending: func(_ context.Context, token []byte) (*PendingResult, error) {
			gotToken = token
			return &PendingResult{Pending: true, ReturnTime: time.Now().Add(time.Hour)}, nil
		},
	}
	srv := &Server{Backend: backend, Signer: signerKey, SignerCert: signerCert}

	token := []byte("pend-token-abc")
	reqDER := buildPKIData(t, []TaggedAttribute{
		newOctetAttr(t, 0, oids.OidCMCQueryPending, token),
	})
	out, err := srv.Respond(context.Background(), reqDER)
	require.NoError(t, err)
	assert.Equal(t, token, gotToken)

	resp, err := ParseResponse(out)
	require.NoError(t, err)
	infos := statusInfos(t, resp)
	require.Len(t, infos, 1)
	assert.Equal(t, StatusPending, infos[0].CMCStatus)
	var pi PendInfo
	_, err = asn1.Unmarshal(infos[0].OtherInfo.FullBytes, &pi)
	require.NoError(t, err)
	assert.Equal(t, token, pi.PendToken)

	// A completed enrollment returns the certificate with a success status.
	backend.queryPending = func(_ context.Context, _ []byte) (*PendingResult, error) {
		return &PendingResult{CertDER: leafDER}, nil
	}
	out, err = srv.Respond(context.Background(), reqDER)
	require.NoError(t, err)
	resp, err = ParseResponse(out)
	require.NoError(t, err)
	infos = statusInfos(t, resp)
	require.Len(t, infos, 1)
	assert.Equal(t, StatusSuccess, infos[0].CMCStatus)
	found := false
	for _, c := range resp.Certificates {
		if bytes.Equal(c.Raw, leafDER) {
			found = true
		}
	}
	assert.True(t, found, "completed enrollment returns the issued certificate")
}

func TestServerRevokeRequest(t *testing.T) {
	signerKey, signerCert := testSignerKey(t)
	caKey, caCert := testSignerKey(t)
	_, leaf := leafCertificate(t, "revoke me", caKey, caCert, big.NewInt(31337))

	var got *RevocationParams
	backend := &fakeBackend{
		revoke: func(_ context.Context, params *RevocationParams) error {
			got = params
			return nil
		},
	}
	srv := &Server{Backend: backend, Signer: signerKey, SignerCert: signerCert, VerifyEnvelope: true}

	rr, err := asn1.Marshal(struct {
		IssuerName     asn1.RawValue
		SerialNumber   *big.Int
		Reason         asn1.Enumerated
		InvalidityDate time.Time `asn1:"optional,generalized"`
		SharedSecret   []byte    `asn1:"optional"`
		Comment        string    `asn1:"optional,utf8"`
	}{
		IssuerName:   asn1.RawValue{FullBytes: caCert.RawSubject},
		SerialNumber: leaf.SerialNumber,
		Reason:       1, // keyCompromise
		Comment:      "lost the key",
	})
	require.NoError(t, err)
	pkData := buildPKIData(t, []TaggedAttribute{NewAttribute(2, oids.OidCMCRevokeRequest, rr)})

	// An unsigned request is rejected when envelope verification is required.
	out, err := srv.Respond(context.Background(), pkData)
	require.NoError(t, err)
	resp, err := ParseResponse(out)
	require.NoError(t, err)
	infos := statusInfos(t, resp)
	require.Len(t, infos, 1)
	assert.Equal(t, StatusFailed, infos[0].CMCStatus)
	var fail int
	_, err = asn1.Unmarshal(infos[0].OtherInfo.FullBytes, &fail)
	require.NoError(t, err)
	assert.Equal(t, int(FailBadMessageCheck), fail)
	assert.Nil(t, got, "backend must not be called for an unverified envelope")

	// A signed envelope reaches the backend with the signer certificate.
	reqKey, reqCert := testSignerKey(t)
	signed := wrapSignedData(t, pkData, oids.OidCTPKIData, reqKey, reqCert)
	out, err = srv.Respond(context.Background(), signed)
	require.NoError(t, err)
	resp, err = ParseResponse(out)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, 0, got.SerialNumber.Cmp(leaf.SerialNumber))
	assert.Equal(t, 1, got.Reason)
	assert.Equal(t, "lost the key", got.Comment)
	require.Len(t, got.SignerCertificates, 1)
	assert.True(t, got.SignerCertificates[0].Equal(reqCert))
	infos = statusInfos(t, resp)
	require.Len(t, infos, 1)
	assert.Equal(t, StatusSuccess, infos[0].CMCStatus)
}

func TestServerConfirmCertAcceptance(t *testing.T) {
	signerKey, signerCert := testSignerKey(t)
	_, caCert := testSignerKey(t)

	var gotIssuer []byte
	var gotSerial *big.Int
	backend := &fakeBackend{
		confirm: func(_ context.Context, issuerNameDER []byte, serial *big.Int) error {
			gotIssuer, gotSerial = issuerNameDER, serial
			return nil
		},
	}
	srv := &Server{Backend: backend, Signer: signerKey, SignerCert: signerCert}

	id, err := asn1.Marshal(IssuerAndSerialNumber{
		IssuerName:   asn1.RawValue{FullBytes: caCert.RawSubject},
		SerialNumber: big.NewInt(1234),
	})
	require.NoError(t, err)
	reqDER := buildPKIData(t, []TaggedAttribute{NewAttribute(1, oids.OidCMCConfirmCertAcceptance, id)})

	_, err = srv.Respond(context.Background(), reqDER)
	require.NoError(t, err)
	assert.Equal(t, caCert.RawSubject, gotIssuer)
	assert.Equal(t, int64(1234), gotSerial.Int64())
}

func TestServerUnhandledControlRejected(t *testing.T) {
	signerKey, signerCert := testSignerKey(t)
	srv := &Server{Backend: &fakeBackend{}, Signer: signerKey, SignerCert: signerCert}

	unknownOID := asn1.ObjectIdentifier{1, 2, 3, 999}
	pkData := buildPKIData(t, []TaggedAttribute{
		NewAttribute(7, unknownOID, mustMarshal(int64(1))),
	})
	out, err := srv.Respond(context.Background(), pkData)
	require.NoError(t, err)
	resp, err := ParseResponse(out)
	require.NoError(t, err)
	infos := statusInfos(t, resp)
	require.Len(t, infos, 1)
	assert.Equal(t, StatusFailed, infos[0].CMCStatus)
	assert.Equal(t, BodyPartList{7}, infos[0].BodyList)

	// An unauthenticated (bare PKIData) request cannot use a
	// cmcControlProcessed mark to suppress the rejection — the mark is only
	// honored when the envelope authenticated the sender.
	listDER, err := MarshalControlList(BodyPartIDRef(7))
	require.NoError(t, err)
	pkData = buildPKIData(t, []TaggedAttribute{
		NewAttribute(1, oids.OidCMCControlProcessed, listDER),
		NewAttribute(7, unknownOID, mustMarshal(int64(1))),
	})
	out, err = srv.Respond(context.Background(), pkData)
	require.NoError(t, err)
	resp, err = ParseResponse(out)
	require.NoError(t, err)
	infos = statusInfos(t, resp)
	require.Len(t, infos, 1)
	assert.Equal(t, StatusFailed, infos[0].CMCStatus)
	assert.Equal(t, BodyPartList{7}, infos[0].BodyList)

	// The same request inside a verified SignedData envelope honors the
	// mark: the unknown control is reported as processed, not failed.
	verifiedSrv := &Server{Backend: &fakeBackend{}, Signer: signerKey, SignerCert: signerCert, VerifyEnvelope: true}
	signed := wrapSignedData(t, pkData, oids.OidCTPKIData, signerKey, signerCert)
	out, err = verifiedSrv.Respond(context.Background(), signed)
	require.NoError(t, err)
	resp, err = ParseResponse(out)
	require.NoError(t, err)
	for _, si := range statusInfos(t, resp) {
		assert.NotEqual(t, StatusFailed, si.CMCStatus)
	}
}

func TestServerEnrollmentAndPending(t *testing.T) {
	signerKey, signerCert := testSignerKey(t)
	caKey, caCert := testSignerKey(t)
	leafDER, _ := leafCertificate(t, "enrolled", caKey, caCert, big.NewInt(77))

	csrDER, _ := buildTestCSR(t, "enroll me")
	token := []byte("work-item-9")
	backend := &fakeBackend{
		issue: func(_ context.Context, _ *Request, tr *TaggedRequest) ([]byte, error) {
			require.Equal(t, BodyPartID(1), tr.BodyPartID)
			return nil, &StatusError{
				Status:   StatusPending,
				Message:  "awaiting approval",
				PendInfo: &PendInfo{PendToken: token, PendTime: time.Now().Add(time.Hour)},
			}
		},
	}
	srv := &Server{Backend: backend, Signer: signerKey, SignerCert: signerCert}

	reqDER := buildPKIData(t, nil, taggedCSR(t, 1, csrDER))
	out, err := srv.Respond(context.Background(), reqDER)
	require.NoError(t, err)
	resp, err := ParseResponse(out)
	require.NoError(t, err)
	infos := statusInfos(t, resp)
	require.Len(t, infos, 1)
	assert.Equal(t, StatusPending, infos[0].CMCStatus)
	var pi PendInfo
	_, err = asn1.Unmarshal(infos[0].OtherInfo.FullBytes, &pi)
	require.NoError(t, err)
	assert.Equal(t, token, pi.PendToken)

	// Issued with no other response data: a certs-only Simple PKI Response.
	backend.issue = func(_ context.Context, _ *Request, _ *TaggedRequest) ([]byte, error) {
		return leafDER, nil
	}
	out, err = srv.Respond(context.Background(), reqDER)
	require.NoError(t, err)
	p7, err := pkcs7.Parse(out)
	require.NoError(t, err)
	require.Empty(t, p7.Signers)
	found := false
	for _, c := range p7.Certificates {
		if bytes.Equal(c.Raw, leafDER) {
			found = true
		}
	}
	assert.True(t, found, "issued certificate in response bag")
}

func TestServerGetCertNotFound(t *testing.T) {
	signerKey, signerCert := testSignerKey(t)
	_, caCert := testSignerKey(t)
	backend := &fakeBackend{
		lookupCert: func(_ context.Context, _ []byte, _ *big.Int) ([]byte, error) {
			return nil, &StatusError{Status: StatusFailed, FailInfo: FailBadCertID, Message: "no such certificate"}
		},
	}
	srv := &Server{Backend: backend, Signer: signerKey, SignerCert: signerCert}

	gc, err := asn1.Marshal(GetCert{IssuerName: dirName(t, caCert), SerialNumber: big.NewInt(1)})
	require.NoError(t, err)
	out, err := srv.Respond(context.Background(), buildPKIData(t, []TaggedAttribute{NewAttribute(3, oids.OidCMCGetCert, gc)}))
	require.NoError(t, err)

	// A failed lookup forces a Full PKI Response (Simple responses carry no
	// status).
	resp, err := ParseResponse(out)
	require.NoError(t, err)
	infos := statusInfos(t, resp)
	require.Len(t, infos, 1)
	assert.Equal(t, StatusFailed, infos[0].CMCStatus)
	var fail int
	_, err = asn1.Unmarshal(infos[0].OtherInfo.FullBytes, &fail)
	require.NoError(t, err)
	assert.Equal(t, int(FailBadCertID), fail)
}

func TestServerGetCertMultipleValues(t *testing.T) {
	signerKey, signerCert := testSignerKey(t)
	caKey, caCert := testSignerKey(t)
	leafDER1, _ := leafCertificate(t, "first", caKey, caCert, big.NewInt(555))
	leafDER2, _ := leafCertificate(t, "second", caKey, caCert, big.NewInt(556))

	var serials []*big.Int
	backend := &fakeBackend{
		lookupCert: func(_ context.Context, _ []byte, s *big.Int) ([]byte, error) {
			serials = append(serials, s)
			if s.Cmp(big.NewInt(555)) == 0 {
				return leafDER1, nil
			}
			return leafDER2, nil
		},
	}
	srv := &Server{Backend: backend, Signer: signerKey, SignerCert: signerCert}

	gc1, err := asn1.Marshal(GetCert{IssuerName: dirName(t, caCert), SerialNumber: big.NewInt(555)})
	require.NoError(t, err)
	gc2, err := asn1.Marshal(GetCert{IssuerName: dirName(t, caCert), SerialNumber: big.NewInt(556)})
	require.NoError(t, err)
	// One attribute carries two getCert values in its SET OF.
	reqDER := buildPKIData(t, []TaggedAttribute{NewAttribute(3, oids.OidCMCGetCert, gc1, gc2)})

	out, err := srv.Respond(context.Background(), reqDER)
	require.NoError(t, err)
	// A pure getCert request yields a Simple PKI Response carrying both
	// certificates.
	p7, err := pkcs7.Parse(out)
	require.NoError(t, err)
	require.Empty(t, p7.Signers)
	require.Len(t, serials, 2, "each control value must be dispatched separately")
	require.Len(t, p7.Certificates, 2)
}

func TestServerPOPRequiredEmitsChallenge(t *testing.T) {
	signerKey, signerCert := testSignerKey(t)
	// The server treats StatusError.Controls opaquely; a minimal value
	// stands in for a full EncryptedPOP challenge.
	challenge := mustMarshal(struct {
		Witness []byte
	}{Witness: []byte("pop-proof")})
	backend := &fakeBackend{
		issue: func(_ context.Context, _ *Request, _ *TaggedRequest) ([]byte, error) {
			return nil, &StatusError{
				Status:   StatusPOPRequired,
				FailInfo: FailPOPRequired,
				Message:  "prove it",
				Controls: []TaggedAttribute{NewAttribute(0, oids.OidCMCEncryptedPOP, challenge)},
			}
		},
	}
	srv := &Server{Backend: backend, Signer: signerKey, SignerCert: signerCert}

	csrDER, _ := buildTestCSR(t, "pop required")
	out, err := srv.Respond(context.Background(), buildPKIData(t, nil, taggedCSR(t, 1, csrDER)))
	require.NoError(t, err)

	resp, err := ParseResponse(out)
	require.NoError(t, err)
	require.Equal(t, EnvelopeSignedData, resp.Envelope)
	// popRequired is a challenge status, not a failure: the response stays a
	// full response carrying the cmcEncryptedPOP control.
	infos := statusInfos(t, resp)
	require.Len(t, infos, 1)
	assert.Equal(t, StatusPOPRequired, infos[0].CMCStatus)
	assert.Equal(t, [][]byte{challenge}, resp.ControlValues(oids.OidCMCEncryptedPOP))
}

func TestServerRejectsUnsignedFullResponse(t *testing.T) {
	caKey, caCert := testSignerKey(t)
	leafDER, _ := leafCertificate(t, "fetched", caKey, caCert, big.NewInt(5))
	crlDER := testCRL(t, caKey, caCert, big.NewInt(6))
	backend := &fakeBackend{
		lookupCert: func(_ context.Context, _ []byte, s *big.Int) ([]byte, error) {
			require.Equal(t, 0, s.Cmp(big.NewInt(5)))
			return leafDER, nil
		},
		lookupCRL: func(_ context.Context, _ []byte, _ *time.Time, _ *asn1.BitString) ([]byte, error) {
			return crlDER, nil
		},
	}
	srv := &Server{Backend: backend}

	// The transactionId keeps the request out of the simple-response path.
	gc, err := asn1.Marshal(GetCert{IssuerName: dirName(t, caCert), SerialNumber: big.NewInt(5)})
	require.NoError(t, err)
	gl, err := asn1.Marshal(GetCRL{
		IssuerName: asn1.RawValue{FullBytes: caCert.RawSubject},
		Time:       time.Now().UTC(),
	})
	require.NoError(t, err)
	reqDER := buildPKIData(t, []TaggedAttribute{
		newIntAttr(t, oids.OidCMCTransactionID, 1),
		NewAttribute(3, oids.OidCMCGetCert, gc),
		NewAttribute(4, oids.OidCMCGetCRL, gl),
	})

	_, err = srv.Respond(context.Background(), reqDER)
	require.ErrorContains(t, err, "requires a response signer")
}
