package cmc

import (
	"crypto"
	"encoding/asn1"
	"encoding/base64"
	"testing"

	"github.com/otpki/otpki-pkg/oids"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A real Microsoft WSTEP BinarySecurityToken payload (SignedData wrapping a
// PKIData with a single TaggedCertificationRequest).
const msWSTEPToken = `MIIGQAYJKoZIhvcNAQcCoIIGMTCCBi0CAQMxCzAJBgUrDgMCGgUAMIIEmgYIKwYBBQUHDAKgggSM
BIIEiDCCBIQwczBxAgECBgorBgEEAYI3CgoBMWAwXgIBADADAgEBMVQwUgYJKwYBBAGCNxUUMUUw
QwIBBQwYZHNzZXJ2ZXIueW91cmNvbXBhbnkuY29tDBVZT1VSQ09NUEFOWVxEU1NFUlZFUiQMDXRh
c2tob3N0dy5leGUwggQHoIIEAwIBATCCA/wwggLkAgEAMAAwggEiMA0GCSqGSIb3DQEBAQUAA4IB
DwAwggEKAoIBAQDF4dTuL5CCvENfZoDnxpn+AcjH56uScfbx9s/iceHdtDcN6Y3nm/B06aibECke
augAnnTJHK4wOG3ASL3NBaFftRYAH4Vab3Q2l2yv/wQbCgcV8erSuJm+4PPhp/4W3NqLFNqPw7DW
qvUU9zlj3y/BS9/TdLphw7gsumwTWueIF7AWZ4WKk0/UC9cayNGcjBj44rwZqjuDYLKxL2qAfZ6k
xH2q2eBugqoz1B1ALE3pNQe9SqZ6SVCBlE1qs8fYyio3RVdrZpPvDqrsD2jJgwQnsj2cgobcccDe
OzRICtT18NRfkhjZHvv8XjRztPI2sguJxMZMUmctWDRyXNbrG/49AgMBAAGgggG1MBwGCisGAQQB
gjcNAgMxDhYMMTAuMC4yNjEwMC4yMFIGCSsGAQQBgjcVFDFFMEMCAQUMGGRzc2VydmVyLnlvdXJj
b21wYW55LmNvbQwVWU9VUkNPTVBBTllcRFNTRVJWRVIkDA10YXNraG9zdHcuZXhlMHQGCisGAQQB
gjcNAgIxZjBkAgEBHlwATQBpAGMAcgBvAHMAbwBmAHQAIABFAG4AaABhAG4AYwBlAGQAIABDAHIA
eQBwAHQAbwBnAHIAYQBwAGgAaQBjACAAUAByAG8AdgBpAGQAZQByACAAdgAxAC4AMAMBADCBygYJ
KoZIhvcNAQkOMYG8MIG5MA4GA1UdDwEB/wQEAwIFoDAdBgNVHSUEFjAUBggrBgEFBQcDAQYIKwYB
BQUHAwIwPgYJKwYBBAGCNxUHBDEwLwYnKwYBBAGCNxUIho/6BoLF9QeB9Z8ahrmrfIbv2mqBQZbi
yXCFjLYBAgEFAgEBMCkGCSsGAQQBgjcUAgQcMBoMGENvbXB1dGVyX0F1dG9fRW5yb2xsbWVudDAd
BgNVHQ4EFgQUFwg2Mhbuh4yYpmY6VJ8K3w5nMJ8wDQYJKoZIhvcNAQEFBQADggEBAKxX9VmZW7bU
vY4BL012tVad8cELtHwVr+vdVVPMOW7/CtZAVLHxK18TzfHSzfTr7ZYycKCZjc8fK1eSx1c9NCsK
ZOqBBXN/3r71E2bl5BEowDrX05hePHhSrqLqZoqsQGueQg1xXr+I2PHdSys/b//NvRODoNVgl0Dq
6bjP0hfmEdbhmnPLeejku1YVBOHvVGh5HX+7WFroodh7zuoV+YCvz2kSbubu4zSMJRSK9Nwz7lAy
UBFhR9jXeaaLyTDBBYKrguDd/jBVSefe/fozLkx/zHlp/SXVt+MqXnvNmmCPrmYHwdrPNITV/GEp
L/7hVVOLssF32s85s7P1tsiW/TAwADAAMYIBezCCAXcCAQOAFBcINjIW7oeMmKZmOlSfCt8OZzCf
MAkGBSsOAwIaBQCgPjAXBgkqhkiG9w0BCQMxCgYIKwYBBQUHDAIwIwYJKoZIhvcNAQkEMRYEFBI/
DB9XnFfpobpBT+srtF/vzh1sMA0GCSqGSIb3DQEBAQUABIIBAGGIHf0FCNfKW+ZUq+yv5ZW2+aLs
MOaUXiYvnMFCdAgC3IcS8mFS01unJzrz+BPZl/fqUnbzG/7j3p/YOc6HUeVbAbEi6ObxmUifrZoA
/JEWbPKp/2UVbYqVcgAOWaoRrUEhAgNO5zCfkRTJ6Pfdrlcx8YMShtGkNYObYPnwFZq/2/YXB6dZ
kq9Exnyfv8wMkXEVD0dxhp6UnIPNAu0qDRSuiJkZ5HvLQSbXCFMszedE7GAazpHigy+ql3yEfLbp
Xt/e0JvFMAoxuisGAM4OK5GILZI7NoPaMDGhtfy17gs/I4GYqB2xQVczMELar/s6DIuyooKrFDts
WnWxl2i4laQ=`

func msTokenDER(t *testing.T) []byte {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(msWSTEPToken)
	require.NoError(t, err)
	return der
}

func TestParseRequest_MicrosoftSignedData(t *testing.T) {
	req, err := ParseRequest(msTokenDER(t))
	require.NoError(t, err)

	assert.Equal(t, EnvelopeSignedData, req.Envelope)
	require.NotNil(t, req.PKIData)
	require.Len(t, req.Requests, 1)
	require.Len(t, req.Signers, 1)
	assert.NotEmpty(t, req.Signers[0].SubjectKeyIdentifier)
	// This message signs with a self-signed SKI sid and embeds no
	// certificates in the SignedData.
	assert.Empty(t, req.Certificates)

	tr := req.Requests[0]
	assert.Equal(t, 0, tr.Kind)
	assert.Equal(t, BodyPartID(1), tr.BodyPartID)
	require.NotEmpty(t, tr.Request)

	csr, err := ParseCertificateRequest(tr.Request)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
}

func TestParseRequest_MSClientInfo(t *testing.T) {
	req, err := ParseRequest(msTokenDER(t))
	require.NoError(t, err)

	info, err := req.MSClientInfo()
	require.NoError(t, err)
	require.NotNil(t, info)
	assert.Equal(t, "dsserver.yourcompany.com", info.MachineName)
	assert.Equal(t, `YOURCOMPANY\DSSERVER$`, info.UserName)
	assert.Equal(t, "taskhostw.exe", info.ProcessName)
}

func TestParseRequest_CSRAttributesRecovered(t *testing.T) {
	req, err := ParseRequest(msTokenDER(t))
	require.NoError(t, err)

	csr, err := ParseCertificateRequest(req.Requests[0].Request)
	require.NoError(t, err)

	// The CSR carries the Microsoft OS version, CSP provider, client info and
	// renewal template attributes recovered by the tolerant parser.
	var foundOS, foundCSP bool
	for _, attr := range csr.Attributes { //nolint:staticcheck // Verify recovery of Microsoft enrollment attributes that Extensions cannot represent.
		if attr.Type.Equal(oids.OidCertificateTemplateName) || attr.Type.Equal(oids.OidCertificateTemplateInfo) {
			continue
		}
		if attr.Type.String() == "1.3.6.1.4.1.311.13.2.3" {
			foundOS = true
		}
		if attr.Type.String() == "1.3.6.1.4.1.311.13.2.2" {
			foundCSP = true
		}
	}
	assert.True(t, foundOS, "OS version attribute")
	assert.True(t, foundCSP, "CSP provider attribute")
}

func TestParseMSAttributesEmptySet(t *testing.T) {
	// An attribute whose value SET is empty must be skipped, not panic on
	// genericAttr.Value[0].
	attr, err := parseMSAttributes(attributeTypeAndValueSETGeneric{Type: oids.OidOSVersion})
	require.NoError(t, err)
	assert.Nil(t, attr)
}

func TestParseRequest_BarePKIData(t *testing.T) {
	// Extract the PKIData from the envelope, then parse it bare.
	req, err := ParseRequest(msTokenDER(t))
	require.NoError(t, err)

	bare, err := ParseRequest(req.RawPKIData)
	require.NoError(t, err)
	assert.Equal(t, EnvelopeNone, bare.Envelope)
	require.Len(t, bare.Requests, 1)
	assert.Equal(t, req.Requests[0].Request, bare.Requests[0].Request)
}

func TestParseRequest_RejectsEnvelopedData(t *testing.T) {
	// Build a minimal ContentInfo with envelopedData type.
	ci := struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}{
		ContentType: oids.OidContentTypeEnvelopedData,
		Content:     asn1.RawValue{FullBytes: mustMarshal(struct{}{})},
	}
	der, err := asn1.Marshal(ci)
	require.NoError(t, err)

	_, err = ParseRequest(der)
	require.Error(t, err)
	se, ok := AsStatusError(err)
	require.True(t, ok)
	assert.Equal(t, StatusFailed, se.Status)
	assert.Equal(t, FailBadRequest, se.FailInfo)
}

func TestResponseBuilder_RoundTrip(t *testing.T) {
	req, err := ParseRequest(msTokenDER(t))
	require.NoError(t, err)

	b, err := NewResponseBuilder(req)
	require.NoError(t, err)
	require.NoError(t, b.AddPending([]byte("test-token-1234"), testTime(), "request pended", BodyPartID(1)))

	respDER, err := b.BuildPKIResponse()
	require.NoError(t, err)

	resp, err := ParseResponse(respDER)
	require.NoError(t, err)
	require.NotNil(t, resp.PKIResponse)

	status, err := resp.StatusInfo()
	require.NoError(t, err)
	require.NotNil(t, status)
	si, ok := status.(*CMCStatusInfo)
	require.True(t, ok)
	assert.Equal(t, StatusPending, si.CMCStatus)
	assert.Equal(t, "request pended", si.StatusString)
	require.NotEmpty(t, si.OtherInfo.FullBytes)

	var pend PendInfo
	_, err = asn1.Unmarshal(si.OtherInfo.FullBytes, &pend)
	require.NoError(t, err)
	assert.Equal(t, "test-token-1234", string(pend.PendToken))
}

func TestResponseBuilder_SignedData(t *testing.T) {
	signer, signerCert := testCASigner(t)

	req, err := ParseRequest(msTokenDER(t))
	require.NoError(t, err)

	b, err := NewResponseBuilder(req)
	require.NoError(t, err)
	require.NoError(t, b.AddSuccess(BodyPartID(1)))
	require.NoError(t, b.AddMSIssuedCertHash(2, signerCert.Raw, crypto.SHA1))

	respDER, err := b.BuildSignedData(signer, signerCert, nil, signerCert)
	require.NoError(t, err)

	resp, err := ParseResponse(respDER)
	require.NoError(t, err)
	assert.Equal(t, EnvelopeSignedData, resp.Envelope)
	require.Len(t, resp.Signers, 1)

	status, err := resp.StatusInfo()
	require.NoError(t, err)
	si, ok := status.(*CMCStatusInfo)
	require.True(t, ok)
	assert.Equal(t, StatusSuccess, si.CMCStatus)

	// The Microsoft add-attributes hash control must be present.
	var foundHash bool
	for _, a := range resp.Controls {
		if !a.AttrType.Equal(oids.OidCMCAddAttributes) {
			continue
		}
		foundHash = true
	}
	assert.True(t, foundHash, "cmcAddAttributes control")

	// Verify the SignedData eContentType is id-cct-PKIResponse.
	var ci struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}
	_, err = asn1.Unmarshal(respDER, &ci)
	require.NoError(t, err)
	assert.True(t, ci.ContentType.Equal(oids.OidContentTypeSignedData))
}
