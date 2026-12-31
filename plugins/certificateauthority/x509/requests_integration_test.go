package x509

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"slices"
	"testing"
	"time"

	crmf "github.com/otpki/otpki-pkg/crmf"
	pkiutil "github.com/otpki/otpki-pkg/pkiutil"

	"github.com/otpki/iogo/crypto/x509"
	"github.com/stretchr/testify/require"

	"github.com/otpki/otpki-pkg/oids"
	certificatev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certificateprofilev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	endentityv1 "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	endentityprofilev1 "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	keyv1 "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	"github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"github.com/otpki/otpki/plugins/certificateauthority/x509/cmc"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"github.com/smallstep/pkcs7"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestIssuePKCS10Requests(t *testing.T) {
	fixture := newRequestIssuanceFixture(t)

	for _, requestFormat := range []string{FormatRequestDER, FormatRequestPEM} {
		t.Run(requestFormat, func(t *testing.T) {
			subjectKey := newRequestTestKey(t)
			dnsName := fmt.Sprintf("%s.p10.example.test", requestFormat)
			request := createPKCS10Request(t, subjectKey, "p10 "+requestFormat, dnsName)
			if requestFormat == FormatRequestPEM {
				request = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: request})
			}

			certificate := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{
				Format: requestFormat,
				Data:   request,
			})
			assertIssuedRequestCertificate(t, certificate, fixture.root, subjectKey.Public(), "p10 "+requestFormat, dnsName)
		})
	}

	t.Run("rejects invalid signature", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		request := createPKCS10Request(t, subjectKey, "invalid p10", "invalid.p10.example.test")
		request[len(request)-1] ^= 1
		if _, err := fixture.provider.IssueCertificate(t.Context(), fixture.issueRequest(&certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestDER,
			Data:   request,
		})); err == nil {
			t.Fatal("expected PKCS#10 request with invalid signature to be rejected")
		}
	})
}

func TestIssueCertificateWithPolicyQualifiersAndInheritedSignature(t *testing.T) {
	fixture := newRequestIssuanceFixture(t)
	var authorityConfig x509v1.AuthorityConfig
	require.NoError(t, fixture.authority.GetProviderConfig().UnmarshalTo(&authorityConfig))
	authorityConfig.SignatureAlgorithm = x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA384
	var err error
	fixture.authority.ProviderConfig, err = anypb.New(&authorityConfig)
	require.NoError(t, err)

	var profileConfig x509v1.CertificateProfileConfig
	require.NoError(t, fixture.profile.GetProviderConfig().UnmarshalTo(&profileConfig))
	profileConfig.SignatureAlgorithm = x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED
	profileConfig.CertificatePoliciesCritical = true
	profileConfig.CertificatePolicies = []*x509v1.CertificatePolicy{{
		Oid:     "1.2.3.4",
		CpsUris: []string{"https://example.test/cps"},
		UserNotices: []*x509v1.PolicyUserNotice{{
			ExplicitText: "Terms of use – Zásady",
			NoticeReference: &x509v1.PolicyNoticeReference{
				Organization: "Example CA", NoticeNumbers: []int64{1, 2},
			},
		}},
	}, {Oid: "2.999.4294967296"}}
	fixture.profile.ProviderConfig, err = anypb.New(&profileConfig)
	require.NoError(t, err)

	cert := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{
		Format: FormatRequestDER,
		Data:   createPKCS10Request(t, newRequestTestKey(t), "Migration", "migration.example.test"),
	})
	parsed, err := x509.ParseCertificate(cert.GetCertificateChain()[0].GetData())
	require.NoError(t, err)
	require.Equal(t, x509.ECDSAWithSHA384, parsed.SignatureAlgorithm)
	require.NoError(t, parsed.CheckSignatureFrom(fixture.root))
	policyIndex := slices.IndexFunc(parsed.Extensions, func(ext pkix.Extension) bool {
		return ext.Id.Equal(oids.OidCertificatePolicies)
	})
	require.NotEqual(t, -1, policyIndex)
	extension := parsed.Extensions[policyIndex]
	require.True(t, extension.Critical)
	var policies []struct {
		OID        asn1.RawValue
		Qualifiers []struct {
			OID   asn1.ObjectIdentifier
			Value asn1.RawValue
		} `asn1:"optional"`
	}
	rest, err := asn1.Unmarshal(extension.Value, &policies)
	require.NoError(t, err)
	require.Empty(t, rest)
	require.Len(t, policies, 2)
	policy := policies[0]
	require.Len(t, policy.Qualifiers, 2)
	require.Empty(t, policies[1].Qualifiers)
	require.Equal(t, oids.OidPolicyQualifierCPS, policy.Qualifiers[0].OID)
	var cps string
	rest, err = asn1.UnmarshalWithParams(policy.Qualifiers[0].Value.FullBytes, &cps, "ia5")
	require.NoError(t, err)
	require.Empty(t, rest)
	require.Equal(t, "https://example.test/cps", cps)

	require.Equal(t, oids.OidPolicyQualifierUserNotice, policy.Qualifiers[1].OID)
	var notice struct {
		Reference struct {
			Organization string `asn1:"utf8"`
			Numbers      []int64
		}
		Text string `asn1:"utf8"`
	}
	rest, err = asn1.Unmarshal(policy.Qualifiers[1].Value.FullBytes, &notice)
	require.NoError(t, err)
	require.Empty(t, rest)
	require.Equal(t, "Terms of use – Zásady", notice.Text)
	require.Equal(t, "Example CA", notice.Reference.Organization)
	require.Equal(t, []int64{1, 2}, notice.Reference.Numbers)
	require.Len(t, parsed.Policies, 2)
	require.Equal(t, "1.2.3.4", parsed.Policies[0].String())
	require.Equal(t, "2.999.4294967296", parsed.Policies[1].String())

	for _, tc := range []struct {
		name        string
		profile, ca x509pb.SignatureAlgorithm
		want        x509.SignatureAlgorithm
	}{
		{
			name:    "explicit profile algorithm overrides CA",
			profile: x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256,
			ca:      x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA384,
			want:    x509.ECDSAWithSHA256,
		},
		{
			name: "both unspecified use signing key default",
			want: x509.ECDSAWithSHA256,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profileConfig.SignatureAlgorithm = tc.profile
			authorityConfig.SignatureAlgorithm = tc.ca
			var err error
			fixture.profile.ProviderConfig, err = anypb.New(&profileConfig)
			require.NoError(t, err)
			fixture.authority.ProviderConfig, err = anypb.New(&authorityConfig)
			require.NoError(t, err)

			cert := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{
				Format: FormatRequestDER,
				Data:   createPKCS10Request(t, newRequestTestKey(t), "Migration", "migration.example.test"),
			})
			parsed, err := x509.ParseCertificate(cert.GetCertificateChain()[0].GetData())
			require.NoError(t, err)
			require.Equal(t, tc.want, parsed.SignatureAlgorithm)
		})
	}

	profileConfig.CertificatePolicies = append(profileConfig.CertificatePolicies, &x509v1.CertificatePolicy{Oid: "1.2.3.4"})
	fixture.profile.ProviderConfig, err = anypb.New(&profileConfig)
	require.NoError(t, err)
	require.ErrorContains(t, fixture.provider.ValidateCertificateProfile(t.Context(), fixture.profile), "duplicate certificate policy")
}

func TestCRLLifetimeAndIssuingDistributionPoint(t *testing.T) {
	fixture := newRequestIssuanceFixture(t)
	var cfg x509v1.AuthorityConfig
	require.NoError(t, fixture.authority.GetProviderConfig().UnmarshalTo(&cfg))
	cfg.CrlValidityPeriod = durationpb.New(7 * 24 * time.Hour)
	cfg.CrlOverlapPeriod = durationpb.New(10 * time.Minute)
	cfg.IncludeCrlIssuingDistributionPoint = true
	const uri = "https://example.test/ca.crl"
	cfg.CrlDistributionPointUris = []string{uri}
	var err error
	fixture.authority.ProviderConfig, err = anypb.New(&cfg)
	require.NoError(t, err)
	lists, err := fixture.provider.CreateRevocationLists(t.Context(), &certificateauthority.CreateRevocationListRequest{
		CertificateAuthority: fixture.authority,
		IssuerCertificate:    fixture.issuer,
		Signer:               fixture.signer,
	})
	require.NoError(t, err)
	require.Len(t, lists, 1)
	list, err := x509.ParseRevocationList(lists[0].GetArtifact().GetData())
	require.NoError(t, err)
	require.NoError(t, list.CheckSignatureFrom(fixture.root))
	require.Equal(t, 7*24*time.Hour, list.NextUpdate.Sub(list.ThisUpdate))
	extIndex := slices.IndexFunc(list.Extensions, func(ext pkix.Extension) bool {
		return ext.Id.Equal(oids.OidIssuingDistributionPoint)
	})
	require.NotEqual(t, -1, extIndex)
	ext := list.Extensions[extIndex]
	require.True(t, ext.Critical)
	var point struct {
		DistributionPoint struct {
			Names []asn1.RawValue `asn1:"tag:0"`
		} `asn1:"tag:0"`
	}
	rest, err := asn1.Unmarshal(ext.Value, &point)
	require.NoError(t, err)
	require.Empty(t, rest)
	require.Len(t, point.DistributionPoint.Names, 1)
	require.Equal(t, 6, point.DistributionPoint.Names[0].Tag)
	require.Equal(t, uri, string(point.DistributionPoint.Names[0].Bytes))

	cfg.IssuerUris = []string{" https://example.test/issuer.cer"}
	fixture.authority.ProviderConfig, err = anypb.New(&cfg)
	require.NoError(t, err)
	require.ErrorContains(t, fixture.provider.ValidateCertificateAuthority(t.Context(), fixture.authority), "leading or trailing whitespace")
}

func TestIssueSubjectDNWithoutProfileSlots(t *testing.T) {
	for _, test := range []struct {
		name         string
		emptyProfile bool
		override     bool
		storedDN     bool
		slots        bool
		wantCN       string
	}{
		{name: "ordinary profile ignores CSR DN"},
		{name: "ordinary profile ignores stored DN", storedDN: true},
		{name: "ordinary profile permits CSR override", override: true, wantCN: "request.example.test"},
		{name: "CSR overrides stored DN", override: true, storedDN: true, wantCN: "request.example.test"},
		{name: "EMPTY permits CSR DN", emptyProfile: true, wantCN: "request.example.test"},
		{name: "EMPTY preserves stored DN", emptyProfile: true, storedDN: true, wantCN: "stored.example.test"},
		{name: "EMPTY permits override", emptyProfile: true, override: true, storedDN: true, wantCN: "request.example.test"},
		{name: "configured slots remain enforced", slots: true, wantCN: "profile.example.test"},
		{name: "configured slots constrain override", slots: true, override: true, wantCN: "profile.example.test"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newRequestIssuanceFixture(t)
			endProfileConfig := &x509v1.EndEntityProfileConfig{}
			if test.slots {
				endProfileConfig.SubjectDnAttributes = []*x509v1.EndEntityProfileSubjectDNAttribute{{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME, AttributeValue: "profile.example.test", Required: true}}
			}
			profileConfig, err := anypb.New(endProfileConfig)
			require.NoError(t, err)
			fixture.endEntityProfile.ProviderConfig = profileConfig
			fixture.endEntityProfile.Id = "00000000-0000-7000-8000-000000000002"
			fixture.endEntityProfile.Name = "EMPTY" // Only the system ID grants the exception.
			if test.emptyProfile {
				fixture.endEntityProfile.Id = "00000000-0000-7000-8000-000000000001"
			}
			profileCfg := &x509v1.CertificateProfileConfig{}
			require.NoError(t, fixture.profile.ProviderConfig.UnmarshalTo(profileCfg))
			profileCfg.AllowCsrSubjectDnOverride = test.override
			packed, err := anypb.New(profileCfg)
			require.NoError(t, err)
			fixture.profile.ProviderConfig = packed
			entityCfg := &x509v1.EndEntityConfig{}
			if test.storedDN {
				entityCfg.SubjectDnAttributes = []*x509pb.SubjectDNAttribute{{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME, AttributeValue: "stored.example.test"}}
			}
			fixture.endEntity.ProviderConfig, err = anypb.New(entityCfg)
			require.NoError(t, err)
			request := createPKCS10Request(t, newRequestTestKey(t), "request.example.test", "request.example.test")
			issued := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{Format: FormatRequestDER, Data: request})
			cert, err := x509.ParseCertificate(issued.GetCertificateChain()[0].GetData())
			require.NoError(t, err)
			require.Equal(t, test.wantCN, cert.Subject.CommonName)
			if test.wantCN == "" {
				require.Empty(t, cert.Subject.Names)
			}
		})
	}
}

func TestIssueCAPathLengthConstraints(t *testing.T) {
	for _, test := range []struct {
		name         string
		length       int64
		explicitZero bool
		wantLength   int
	}{
		{name: "unlimited", wantLength: -1},
		{name: "explicit zero", explicitZero: true, wantLength: 0},
		{name: "bounded", length: 2, wantLength: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newRequestIssuanceFixture(t)
			profile := newRequestTestRootProfile(t)
			config := &x509v1.CertificateProfileConfig{}
			if err := profile.ProviderConfig.UnmarshalTo(config); err != nil {
				t.Fatal(err)
			}
			config.MaxPathLength = test.length
			config.MaxPathLengthZero = test.explicitZero
			packed, err := anypb.New(config)
			if err != nil {
				t.Fatal(err)
			}
			profile.ProviderConfig = packed
			request, err := fixture.provider.CreateSigningRequest(t.Context(), &certificateauthority.CreateSigningRequestRequest{
				CertificateAuthority: fixture.authority, CertificateProfile: profile, Signer: fixture.signer,
			})
			if err != nil {
				t.Fatal(err)
			}
			issued, err := fixture.provider.IssueCertificate(t.Context(), &certificateauthority.IssueCertificateRequest{
				CertificateAuthority: fixture.authority, CertificateProfile: profile, Signer: fixture.signer, SigningRequest: request,
			})
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := x509.ParseCertificate(issued.GetCertificateChain()[0].GetData())
			if err != nil {
				t.Fatal(err)
			}
			if parsed.MaxPathLen != test.wantLength || parsed.MaxPathLenZero != test.explicitZero {
				t.Fatalf("path constraint = (%d, %t), want (%d, %t)", parsed.MaxPathLen, parsed.MaxPathLenZero, test.wantLength, test.explicitZero)
			}
		})
	}
}

func TestIssueRequestHonorsAllowedKeyTypes(t *testing.T) {
	t.Run("primary key", func(t *testing.T) {
		fixture := newRequestIssuanceFixture(t)
		profileConfig := &x509v1.CertificateProfileConfig{}
		if err := fixture.profile.ProviderConfig.UnmarshalTo(profileConfig); err != nil {
			t.Fatal(err)
		}
		profileConfig.AvailableKeyTypes = []keyv1.KeyType{keyv1.KeyType_KEY_TYPE_RSA_2048}
		packed, err := anypb.New(profileConfig)
		if err != nil {
			t.Fatal(err)
		}
		fixture.profile.ProviderConfig = packed

		if _, err := fixture.provider.IssueCertificate(t.Context(), fixture.issueRequest(&certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestDER,
			Data:   createPKCS10Request(t, newRequestTestKey(t), "disallowed", "disallowed.example.test"),
		})); err == nil {
			t.Fatal("expected disallowed primary key type to be rejected")
		}
	})

	t.Run("alternative key", func(t *testing.T) {
		fixture := newRequestIssuanceFixture(t)
		profileConfig := &x509v1.CertificateProfileConfig{}
		if err := fixture.profile.ProviderConfig.UnmarshalTo(profileConfig); err != nil {
			t.Fatal(err)
		}
		profileConfig.AvailableAlternativeKeyTypes = []keyv1.KeyType{keyv1.KeyType_KEY_TYPE_RSA_2048}
		packed, err := anypb.New(profileConfig)
		if err != nil {
			t.Fatal(err)
		}
		fixture.profile.ProviderConfig = packed

		if _, err := fixture.provider.IssueCertificate(t.Context(), fixture.issueRequest(&certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestDER,
			Data: createHybridPKCS10Request(
				t,
				newRequestTestKey(t),
				newRequestTestKey(t),
				"disallowed alt",
				"disallowed-alt.example.test",
			),
		})); err == nil {
			t.Fatal("expected disallowed alternative key type to be rejected")
		}
	})
}

func TestIssuePKCS10RequestUsesVerifiedAlternativePublicKey(t *testing.T) {
	fixture := newRequestIssuanceFixture(t)
	profileConfig := &x509v1.CertificateProfileConfig{}
	if err := fixture.profile.ProviderConfig.UnmarshalTo(profileConfig); err != nil {
		t.Fatal(err)
	}
	profileConfig.AvailableAlternativeKeyTypes = []keyv1.KeyType{keyv1.KeyType_KEY_TYPE_ECDSA_P256}
	packed, err := anypb.New(profileConfig)
	if err != nil {
		t.Fatal(err)
	}
	fixture.profile.ProviderConfig = packed

	primaryKey := newRequestTestKey(t)
	alternativeKey := newRequestTestKey(t)
	certificate := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{
		Format: FormatRequestDER,
		Data: createHybridPKCS10Request(
			t,
			primaryKey,
			alternativeKey,
			"hybrid pkcs10",
			"hybrid-pkcs10.example.test",
		),
	})
	leaf, err := x509.ParseCertificate(certificate.GetCertificateChain()[0].GetData())
	if err != nil {
		t.Fatal(err)
	}
	if !samePublicKey(leaf.AlternativePublicKey, alternativeKey.Public()) {
		t.Fatal("issued certificate alternative public key does not match verified request alternative public key")
	}
}

func TestIssuePKCS10RequestRejectsUnprovenAlternativePublicKey(t *testing.T) {
	fixture := newRequestIssuanceFixture(t)
	primaryKey := newRequestTestKey(t)
	alternativeKey := newRequestTestKey(t)
	if _, err := fixture.provider.IssueCertificate(t.Context(), fixture.issueRequest(&certificateauthorityv1.CertificateAuthorityArtifact{
		Format: FormatRequestDER,
		Data: createPKCS10RequestWithAlternativePublicKey(
			t,
			primaryKey,
			alternativeKey.Public(),
			"unproven hybrid pkcs10",
			"unproven-hybrid-pkcs10.example.test",
		),
	})); err == nil {
		t.Fatal("expected PKCS#10 request with unproven alternative public key to be rejected")
	}
}

func TestIssueCRMFRequest(t *testing.T) {
	fixture := newRequestIssuanceFixture(t)
	subjectKey := newRequestTestKey(t)
	dnsName := "crmf.example.test"
	request := createCRMFRequest(t, subjectKey, "crmf subject", dnsName)

	parsed, err := crmf.UnmarshalCertReqMessagesWithRaw(request)
	if err != nil {
		t.Fatalf("decode generated CRMF request: %v", err)
	}
	if len(parsed) != 1 || parsed[0].CertReq.CertTemplate.Subject.Bytes == nil {
		t.Fatal("generated CRMF request does not contain one complete certificate request")
	}

	certificate := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{
		Format: FormatRequestCRMFDER,
		Data:   request,
	})
	assertIssuedRequestCertificate(t, certificate, fixture.root, subjectKey.Public(), "crmf subject", dnsName)
	leaf, err := x509.ParseCertificate(certificate.GetCertificateChain()[0].GetData())
	if err != nil {
		t.Fatal(err)
	}
	if leaf.AlternativePublicKey != nil {
		t.Fatal("CRMF request unexpectedly issued an alternative public key")
	}
}

// crmfDERWithSignaturePOP wraps a CertReqMsg in a crmf-der artifact (SEQUENCE
// OF) with a signature-style POP (popo [1] POPOSigningKey) over the certReq,
// signed by popKey — which need not be the certified key.
func crmfDERWithSignaturePOP(t *testing.T, msg crmf.CertReqMsg, popKey *ecdsa.PrivateKey) []byte {
	t.Helper()
	certReqDER := mustMarshalASN1(t, msg.CertReq)
	sum := sha256.Sum256(certReqDER)
	sig, err := ecdsa.SignASN1(rand.Reader, popKey, sum[:])
	if err != nil {
		t.Fatalf("sign CRMF POP: %v", err)
	}
	pskDER := mustMarshalASN1(t, cmc.POPOSigningKey{
		AlgorithmIdentifier: pkix.AlgorithmIdentifier{Algorithm: oids.OidSignatureECDSAWithSHA256},
		Signature:           asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	})
	var psk asn1.RawValue
	if _, err := asn1.Unmarshal(pskDER, &psk); err != nil {
		t.Fatalf("decode POPOSigningKey: %v", err)
	}
	msg.Popo = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: psk.Bytes}
	der, err := asn1.Marshal([]crmf.CertReqMsg{msg})
	if err != nil {
		t.Fatalf("marshal CRMF request: %v", err)
	}
	return der
}

func TestIssueCRMFRequestVerifiesSignaturePOP(t *testing.T) {
	subjectKey := newRequestTestKey(t)

	// A signature POP under the certified key issues.
	fixture := newRequestIssuanceFixture(t)
	request := crmfDERWithSignaturePOP(t,
		crmfRequestMessage(t, 1, subjectKey.Public(), "crmf-pop.example.test", "crmf pop"),
		subjectKey)
	certificate := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{
		Format: FormatRequestCRMFDER,
		Data:   request,
	})
	assertIssuedRequestCertificate(t, certificate, fixture.root, subjectKey.Public(), "crmf pop", "crmf-pop.example.test")

	// A signature POP under a different key is forged — rejected.
	fixture = newRequestIssuanceFixture(t)
	forged := crmfDERWithSignaturePOP(t,
		crmfRequestMessage(t, 1, subjectKey.Public(), "crmf-forged.example.test", "crmf forged"),
		newRequestTestKey(t))
	if _, err := fixture.provider.IssueCertificate(t.Context(), fixture.issueRequest(&certificateauthorityv1.CertificateAuthorityArtifact{
		Format: FormatRequestCRMFDER,
		Data:   forged,
	})); err == nil {
		t.Fatal("expected CRMF request with a forged signature POP to be rejected")
	}
}

func TestIssueCRMFRequestRejectsAlternativeKeyExtension(t *testing.T) {
	fixture := newRequestIssuanceFixture(t)
	primaryKey := newRequestTestKey(t)
	alternativeKey := newRequestTestKey(t)
	alternativePublicKeyDER, err := x509.MarshalPKIXPublicKey(alternativeKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	request := crmfRequestMessage(t, 1, primaryKey.Public(), "hybrid.crmf.example.test", "hybrid CRMF")
	request.CertReq.CertTemplate.Extensions = append(request.CertReq.CertTemplate.Extensions, pkix.Extension{
		Id:    alternativePublicKeyOID,
		Value: alternativePublicKeyDER,
	})
	der, err := asn1.Marshal([]crmf.CertReqMsg{request})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.provider.IssueCertificate(t.Context(), fixture.issueRequest(&certificateauthorityv1.CertificateAuthorityArtifact{
		Format: FormatRequestCRMFDER,
		Data:   der,
	})); err == nil {
		t.Fatal("expected CRMF request with an alternative public key extension to be rejected")
	}
}

// cmcPKIData wraps a PKCS#10 or CRMF request in a CMC Full PKI Request body
// with the given controls.
func cmcPKIData(t *testing.T, csrDER []byte, controls []cmc.TaggedAttribute) []byte {
	t.Helper()
	inner := append(mustMarshalASN1(t, int64(1)), csrDER...)
	tr := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}
	der, err := asn1.Marshal(cmc.PKIData{
		ControlSequence:  controls,
		ReqSequence:      []asn1.RawValue{tr},
		CmsSequence:      []cmc.TaggedContentInfo{},
		OtherMsgSequence: []cmc.OtherMsg{},
	})
	if err != nil {
		t.Fatalf("marshal CMC PKIData: %v", err)
	}
	return der
}

// cmcCRMFData wraps a CRMF CertReqMsg in a CMC Full PKI Request body. The
// message gets a signature-style POP (popo [1] IMPLICIT POPOSigningKey) over
// the certReq, signed by key — CMC identity proofs do not satisfy POP.
func cmcCRMFData(t *testing.T, msg crmf.CertReqMsg, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	certReqDER := mustMarshalASN1(t, msg.CertReq)
	sum := sha256.Sum256(certReqDER)
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatalf("sign CRMF POP: %v", err)
	}
	pskDER := mustMarshalASN1(t, cmc.POPOSigningKey{
		AlgorithmIdentifier: pkix.AlgorithmIdentifier{Algorithm: oids.OidSignatureECDSAWithSHA256},
		Signature:           asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	})
	var psk asn1.RawValue
	if _, err := asn1.Unmarshal(pskDER, &psk); err != nil {
		t.Fatalf("decode POPOSigningKey: %v", err)
	}
	msg.Popo = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: psk.Bytes}

	msgDER, err := asn1.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal CertReqMsg: %v", err)
	}
	var msgSeq asn1.RawValue
	if _, err := asn1.Unmarshal(msgDER, &msgSeq); err != nil {
		t.Fatalf("decode CertReqMsg: %v", err)
	}
	tr := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: msgSeq.Bytes}
	der, err := asn1.Marshal(cmc.PKIData{
		ReqSequence:      []asn1.RawValue{tr},
		CmsSequence:      []cmc.TaggedContentInfo{},
		OtherMsgSequence: []cmc.OtherMsg{},
	})
	if err != nil {
		t.Fatalf("marshal CMC PKIData: %v", err)
	}
	return der
}

func mustMarshalASN1(t *testing.T, v any) []byte {
	t.Helper()
	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %T: %v", v, err)
	}
	return der
}

func TestIssueCMCRequest(t *testing.T) {
	fixture := newRequestIssuanceFixture(t)

	t.Run("bare PKIData with PKCS#10", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		dnsName := "cmc.example.test"
		csrDER := createPKCS10Request(t, subjectKey, "cmc subject", dnsName)
		pkData := cmcPKIData(t, csrDER, []cmc.TaggedAttribute{
			cmc.NewAttribute(0, oids.OidCMCSenderNonce, mustMarshalASN1(t, []byte("nonce-123"))),
			cmc.NewAttribute(0, oids.OidCMCTransactionID, mustMarshalASN1(t, int64(42))),
		})
		certificate := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   pkData,
		})
		assertIssuedRequestCertificate(t, certificate, fixture.root, subjectKey.Public(), "cmc subject", dnsName)
	})

	t.Run("SignedData envelope", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		csrDER := createPKCS10Request(t, subjectKey, "cmc signed", "cmc-signed.example.test")
		pkData := cmcPKIData(t, csrDER, nil)
		sd, err := pkcs7.NewSignedData(pkData)
		if err != nil {
			t.Fatalf("create signed data: %v", err)
		}
		sd.GetSignedData().ContentInfo.ContentType = oids.OidCTPKIData
		rootCert, err := fixture.root.ToStdX509()
		require.NoError(t, err)
		sd.AddCertificate(rootCert)
		if err := sd.AddSignerChain(rootCert, fixture.signer, nil, pkcs7.SignerInfoConfig{}); err != nil {
			t.Fatalf("add signer: %v", err)
		}
		signed, err := sd.Finish()
		if err != nil {
			t.Fatalf("finish signed data: %v", err)
		}
		certificate := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   signed,
		})
		assertIssuedRequestCertificate(t, certificate, fixture.root, subjectKey.Public(), "cmc signed", "cmc-signed.example.test")
	})

	t.Run("CRMF request with signature POP", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		dnsName := "cmc-crmf.example.test"
		pkData := cmcCRMFData(t, crmfRequestMessage(t, 1, subjectKey.Public(), dnsName, "cmc crmf"), subjectKey)
		certificate := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   pkData,
		})
		assertIssuedRequestCertificate(t, certificate, fixture.root, subjectKey.Public(), "cmc crmf", dnsName)
	})

	t.Run("identity proof does not satisfy CRMF POP", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		msg := crmfRequestMessage(t, 1, subjectKey.Public(), "cmc-noid.example.test", "cmc noid")
		msgDER, err := asn1.Marshal(msg)
		if err != nil {
			t.Fatalf("marshal CertReqMsg: %v", err)
		}
		var msgSeq asn1.RawValue
		if _, err := asn1.Unmarshal(msgDER, &msgSeq); err != nil {
			t.Fatalf("decode CertReqMsg: %v", err)
		}
		tr := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: msgSeq.Bytes}
		reqSeqDER, err := asn1.Marshal([]asn1.RawValue{tr})
		if err != nil {
			t.Fatalf("marshal reqSequence: %v", err)
		}
		// The bare-hash "witness" an attacker can compute — the request must
		// be rejected regardless: identity proof is not key POP, and without
		// a shared secret it cannot be verified at all.
		proof := sha256.Sum256(reqSeqDER)
		pkData, err := asn1.Marshal(cmc.PKIData{
			ControlSequence: []cmc.TaggedAttribute{
				cmc.NewAttribute(0, oids.OidCMCIdentityProof, mustMarshalASN1(t, proof[:])),
			},
			ReqSequence:      []asn1.RawValue{tr},
			CmsSequence:      []cmc.TaggedContentInfo{},
			OtherMsgSequence: []cmc.OtherMsg{},
		})
		if err != nil {
			t.Fatalf("marshal CMC PKIData: %v", err)
		}
		_, err = fixture.provider.IssueCertificate(t.Context(), fixture.issueRequest(&certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   pkData,
		}))
		if err == nil {
			t.Fatal("expected CRMF request backed only by identity proof to be rejected")
		}
	})

	t.Run("rejects tampered PKCS#10", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		csrDER := createPKCS10Request(t, subjectKey, "cmc tampered", "cmc-tampered.example.test")
		csrDER[len(csrDER)-1] ^= 1
		pkData := cmcPKIData(t, csrDER, nil)
		if _, err := fixture.provider.IssueCertificate(t.Context(), fixture.issueRequest(&certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   pkData,
		})); err == nil {
			t.Fatal("expected CMC request with invalid CSR signature to be rejected")
		}
	})

	t.Run("identity extraction", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		csrDER := createPKCS10Request(t, subjectKey, "cmc identity", "cmc-identity.example.test")
		pkData := cmcPKIData(t, csrDER, nil)
		dn, san, err := EndEntityIdentityFromSigningRequest(&certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   pkData,
		})
		if err != nil {
			t.Fatalf("extract identity from CMC request: %v", err)
		}
		if len(dn) == 0 || dn[0].GetAttributeValue() != "cmc identity" {
			t.Fatalf("CMC DN attributes = %v, want common name", dn)
		}
		if len(san) == 0 || san[0].GetAttributeValue() != "cmc-identity.example.test" {
			t.Fatalf("CMC SAN attributes = %v, want DNS name", san)
		}
	})

	t.Run("addExtensions applies a custom extension", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		csrDER := createPKCS10Request(t, subjectKey, "cmc addext", "cmc-addext.example.test")
		customOID := asn1.ObjectIdentifier{1, 2, 3, 4, 5}
		addExt, err := asn1.Marshal(cmc.AddExtensions{
			PkiDataReference: 0,
			CertReferences:   []cmc.BodyPartID{1},
			Extensions:       []pkix.Extension{{Id: customOID, Value: mustMarshalASN1(t, []byte("control ext"))}},
		})
		if err != nil {
			t.Fatalf("marshal addExtensions: %v", err)
		}
		pkData := cmcPKIData(t, csrDER, []cmc.TaggedAttribute{
			cmc.NewAttribute(10, oids.OidCMCAddExtensions, addExt),
		})
		certificate := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   pkData,
		})
		leaf, err := x509.ParseCertificate(certificate.GetCertificateChain()[0].GetData())
		if err != nil {
			t.Fatal(err)
		}
		var found bool
		for _, ext := range leaf.Extensions {
			if ext.Id.Equal(customOID) {
				found = true
			}
		}
		if !found {
			t.Fatal("issued certificate is missing the addExtensions-supplied extension")
		}
	})

	t.Run("addExtensions conflicts with a request extension", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		// The CSR already carries a SAN extension; adding another SAN via the
		// control conflicts within the PKIData.
		csrDER := createPKCS10Request(t, subjectKey, "cmc conflict", "cmc-conflict.example.test")
		sanDER, err := asn1.Marshal([]asn1.RawValue{{
			Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("added.example.test"),
		}})
		if err != nil {
			t.Fatalf("marshal SAN: %v", err)
		}
		var sanSeq asn1.RawValue
		if _, err := asn1.Unmarshal(sanDER, &sanSeq); err != nil {
			t.Fatal(err)
		}
		addExt, err := asn1.Marshal(cmc.AddExtensions{
			PkiDataReference: 0,
			CertReferences:   []cmc.BodyPartID{1},
			Extensions:       []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: sanSeq.Bytes}},
		})
		if err != nil {
			t.Fatalf("marshal addExtensions: %v", err)
		}
		pkData := cmcPKIData(t, csrDER, []cmc.TaggedAttribute{
			cmc.NewAttribute(10, oids.OidCMCAddExtensions, addExt),
		})
		_, err = fixture.provider.IssueCertificate(t.Context(), fixture.issueRequest(&certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   pkData,
		}))
		se, ok := cmc.AsStatusError(err)
		if !ok || se.FailInfo != cmc.FailBadRequest {
			t.Fatalf("expected badRequest conflict failure, got %v", err)
		}
	})

	t.Run("addExtensions denied when override disabled", func(t *testing.T) {
		subFixture := newRequestIssuanceFixture(t)
		profileConfig := &x509v1.CertificateProfileConfig{}
		if err := subFixture.profile.ProviderConfig.UnmarshalTo(profileConfig); err != nil {
			t.Fatal(err)
		}
		profileConfig.AllowCsrExtensionOverride = false
		packed, err := anypb.New(profileConfig)
		if err != nil {
			t.Fatal(err)
		}
		subFixture.profile.ProviderConfig = packed

		subjectKey := newRequestTestKey(t)
		csrDER := createPKCS10Request(t, subjectKey, "cmc denied", "cmc-denied.example.test")
		addExt, err := asn1.Marshal(cmc.AddExtensions{
			PkiDataReference: 0,
			CertReferences:   []cmc.BodyPartID{1},
			Extensions:       []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 6}, Value: mustMarshalASN1(t, []byte("x"))}},
		})
		if err != nil {
			t.Fatalf("marshal addExtensions: %v", err)
		}
		pkData := cmcPKIData(t, csrDER, []cmc.TaggedAttribute{
			cmc.NewAttribute(10, oids.OidCMCAddExtensions, addExt),
		})
		_, err = subFixture.provider.IssueCertificate(t.Context(), subFixture.issueRequest(&certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   pkData,
		}))
		se, ok := cmc.AsStatusError(err)
		if !ok || se.FailInfo != cmc.FailUnsupportedExt {
			t.Fatalf("expected unsupportedExt failure, got %v", err)
		}
	})

	t.Run("modCertTemplate replaces subject and adds extension", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		csrDER := createPKCS10Request(t, subjectKey, "cmc original", "cmc-mod.example.test")
		customOID := asn1.ObjectIdentifier{1, 2, 3, 4, 7}

		subjectRDN, err := asn1.Marshal(pkix.Name{CommonName: "cmc modded"}.ToRDNSequence())
		if err != nil {
			t.Fatal(err)
		}
		var subjectSeq asn1.RawValue
		if _, err := asn1.Unmarshal(subjectRDN, &subjectSeq); err != nil {
			t.Fatal(err)
		}
		var certTemplateBytes []byte
		certTemplateBytes = append(certTemplateBytes, mustMarshalASN1(t, asn1.RawValue{
			Class: asn1.ClassContextSpecific, Tag: 5, IsCompound: true, Bytes: subjectSeq.Bytes,
		})...)
		certTemplateBytes = append(certTemplateBytes, mustMarshalASN1(t, asn1.RawValue{
			Class: asn1.ClassContextSpecific, Tag: 9, IsCompound: true,
			Bytes: mustMarshalASN1(t, pkix.Extension{Id: customOID, Value: mustMarshalASN1(t, []byte("mod ext"))}),
		})...)
		certTemplateDER := mustMarshalASN1(t, asn1.RawValue{
			Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: certTemplateBytes,
		})

		mod, err := asn1.Marshal(cmc.ModCertTemplate{
			PkiDataReference: cmc.BodyPartPath{0},
			CertReferences:   cmc.BodyPartList{1},
			CertTemplate:     asn1.RawValue{FullBytes: certTemplateDER},
		})
		if err != nil {
			t.Fatalf("marshal modCertTemplate: %v", err)
		}
		pkData := cmcPKIData(t, csrDER, []cmc.TaggedAttribute{
			cmc.NewAttribute(11, oids.OidCMCModCertTemplate, mod),
		})
		certificate := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   pkData,
		})
		leaf, err := x509.ParseCertificate(certificate.GetCertificateChain()[0].GetData())
		if err != nil {
			t.Fatal(err)
		}
		if leaf.Subject.CommonName != "cmc modded" {
			t.Fatalf("issued certificate CN = %q, want %q", leaf.Subject.CommonName, "cmc modded")
		}
		var found bool
		for _, ext := range leaf.Extensions {
			if ext.Id.Equal(customOID) {
				found = true
			}
		}
		if !found {
			t.Fatal("issued certificate is missing the modCertTemplate-supplied extension")
		}
	})

	t.Run("modCertTemplate delete removes a request extension", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		customOID := asn1.ObjectIdentifier{1, 2, 3, 4, 8}
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:            pkix.Name{CommonName: "cmc del"},
			DNSNames:           []string{"cmc-del.example.test"},
			SignatureAlgorithm: x509.ECDSAWithSHA256,
			ExtraExtensions:    []pkix.Extension{{Id: customOID, Value: mustMarshalASN1(t, []byte("delete me"))}},
		}, subjectKey)
		if err != nil {
			t.Fatalf("create PKCS#10 request: %v", err)
		}

		var certTemplateBytes []byte
		certTemplateBytes = append(certTemplateBytes, mustMarshalASN1(t, asn1.RawValue{
			Class: asn1.ClassContextSpecific, Tag: 9, IsCompound: true,
			Bytes: mustMarshalASN1(t, pkix.Extension{Id: customOID, Value: mustMarshalASN1(t, []byte("delete me"))}),
		})...)
		certTemplateDER := mustMarshalASN1(t, asn1.RawValue{
			Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: certTemplateBytes,
		})
		mod, err := asn1.Marshal(cmc.ModCertTemplate{
			PkiDataReference: cmc.BodyPartPath{0},
			CertReferences:   cmc.BodyPartList{1},
			Replace:          asn1.RawValue{FullBytes: mustMarshalASN1(t, false)},
			CertTemplate:     asn1.RawValue{FullBytes: certTemplateDER},
		})
		if err != nil {
			t.Fatalf("marshal modCertTemplate: %v", err)
		}
		pkData := cmcPKIData(t, csrDER, []cmc.TaggedAttribute{
			cmc.NewAttribute(11, oids.OidCMCModCertTemplate, mod),
		})
		certificate := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   pkData,
		})
		leaf, err := x509.ParseCertificate(certificate.GetCertificateChain()[0].GetData())
		if err != nil {
			t.Fatal(err)
		}
		for _, ext := range leaf.Extensions {
			if ext.Id.Equal(customOID) {
				t.Fatal("modCertTemplate replace=false did not remove the request extension")
			}
		}
	})

	t.Run("modCertTemplate explicit subject encoding", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		csrDER := createPKCS10Request(t, subjectKey, "cmc explicit original", "cmc-explicit.example.test")

		subjectRDN, err := asn1.Marshal(pkix.Name{CommonName: "cmc explicit modded"}.ToRDNSequence())
		if err != nil {
			t.Fatal(err)
		}
		// Spec-correct form: [5] EXPLICIT wraps the whole Name RDNSequence
		// encoding (Bytes holds the inner SEQUENCE TLV, not its contents).
		certTemplateDER := mustMarshalASN1(t, asn1.RawValue{
			Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
			Bytes: mustMarshalASN1(t, asn1.RawValue{
				Class: asn1.ClassContextSpecific, Tag: 5, IsCompound: true, Bytes: subjectRDN,
			}),
		})
		mod, err := asn1.Marshal(cmc.ModCertTemplate{
			PkiDataReference: cmc.BodyPartPath{0},
			CertReferences:   cmc.BodyPartList{1},
			CertTemplate:     asn1.RawValue{FullBytes: certTemplateDER},
		})
		if err != nil {
			t.Fatalf("marshal modCertTemplate: %v", err)
		}
		pkData := cmcPKIData(t, csrDER, []cmc.TaggedAttribute{
			cmc.NewAttribute(11, oids.OidCMCModCertTemplate, mod),
		})
		certificate := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   pkData,
		})
		leaf, err := x509.ParseCertificate(certificate.GetCertificateChain()[0].GetData())
		if err != nil {
			t.Fatal(err)
		}
		if leaf.Subject.CommonName != "cmc explicit modded" {
			t.Fatalf("issued certificate CN = %q, want %q", leaf.Subject.CommonName, "cmc explicit modded")
		}
	})

	t.Run("controlProcessed skips a marked control", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		csrDER := createPKCS10Request(t, subjectKey, "cmc processed", "cmc-processed.example.test")
		customOID := asn1.ObjectIdentifier{1, 2, 3, 4, 9}
		addExt, err := asn1.Marshal(cmc.AddExtensions{
			PkiDataReference: 0,
			CertReferences:   []cmc.BodyPartID{1},
			Extensions:       []pkix.Extension{{Id: customOID, Value: mustMarshalASN1(t, []byte("already applied"))}},
		})
		if err != nil {
			t.Fatalf("marshal addExtensions: %v", err)
		}
		// An upstream RA already applied the control at bodyPartID 10; the
		// provider must not re-apply (or re-policy) it.
		listDER, err := cmc.MarshalControlList(cmc.BodyPartIDRef(10))
		if err != nil {
			t.Fatalf("marshal controlProcessed list: %v", err)
		}
		pkData := cmcPKIData(t, csrDER, []cmc.TaggedAttribute{
			cmc.NewAttribute(10, oids.OidCMCAddExtensions, addExt),
			cmc.NewAttribute(2, oids.OidCMCControlProcessed, listDER),
		})
		certificate := fixture.issue(t, &certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   pkData,
		})
		leaf, err := x509.ParseCertificate(certificate.GetCertificateChain()[0].GetData())
		if err != nil {
			t.Fatal(err)
		}
		for _, ext := range leaf.Extensions {
			if ext.Id.Equal(customOID) {
				t.Fatal("processed addExtensions control was re-applied")
			}
		}
	})

	t.Run("modCertTemplate rejects CA-owned fields", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		csrDER := createPKCS10Request(t, subjectKey, "cmc ca owned", "cmc-ca.example.test")
		// [1] serialNumber is CA-owned: its mere presence must be refused.
		certTemplateDER := mustMarshalASN1(t, asn1.RawValue{
			Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
			Bytes: mustMarshalASN1(t, asn1.RawValue{
				Class: asn1.ClassContextSpecific, Tag: 1, Bytes: []byte{0x2a},
			}),
		})
		mod, err := asn1.Marshal(cmc.ModCertTemplate{
			PkiDataReference: cmc.BodyPartPath{0},
			CertReferences:   cmc.BodyPartList{1},
			CertTemplate:     asn1.RawValue{FullBytes: certTemplateDER},
		})
		if err != nil {
			t.Fatalf("marshal modCertTemplate: %v", err)
		}
		pkData := cmcPKIData(t, csrDER, []cmc.TaggedAttribute{
			cmc.NewAttribute(11, oids.OidCMCModCertTemplate, mod),
		})
		_, err = fixture.provider.IssueCertificate(t.Context(), fixture.issueRequest(&certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   pkData,
		}))
		se, ok := cmc.AsStatusError(err)
		if !ok || se.FailInfo != cmc.FailUnsupportedExt {
			t.Fatalf("expected unsupportedExt failure, got %v", err)
		}
	})

	t.Run("rejects CRMF without proof of possession", func(t *testing.T) {
		subjectKey := newRequestTestKey(t)
		msg := crmfRequestMessage(t, 1, subjectKey.Public(), "cmc-nopop.example.test", "cmc nopop")
		msgDER, err := asn1.Marshal(msg)
		if err != nil {
			t.Fatalf("marshal CertReqMsg: %v", err)
		}
		var msgSeq asn1.RawValue
		if _, err := asn1.Unmarshal(msgDER, &msgSeq); err != nil {
			t.Fatalf("decode CertReqMsg: %v", err)
		}
		tr := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: msgSeq.Bytes}
		pkData, err := asn1.Marshal(cmc.PKIData{
			ReqSequence:      []asn1.RawValue{tr},
			CmsSequence:      []cmc.TaggedContentInfo{},
			OtherMsgSequence: []cmc.OtherMsg{},
		})
		if err != nil {
			t.Fatalf("marshal CMC PKIData: %v", err)
		}
		if _, err := fixture.provider.IssueCertificate(t.Context(), fixture.issueRequest(&certificateauthorityv1.CertificateAuthorityArtifact{
			Format: FormatRequestCMCDER,
			Data:   pkData,
		})); err == nil {
			t.Fatal("expected CMC CRMF request without POP to be rejected")
		}
	})
}

func TestIssueCRMFRequestRejectsMultipleRequests(t *testing.T) {
	fixture := newRequestIssuanceFixture(t)
	firstKey := newRequestTestKey(t)
	secondKey := newRequestTestKey(t)
	first := crmfRequestMessage(t, 1, firstKey.Public(), "first.crmf.example.test", "first")
	second := crmfRequestMessage(t, 2, secondKey.Public(), "second.crmf.example.test", "second")
	request, err := asn1.Marshal([]crmf.CertReqMsg{first, second})
	if err != nil {
		t.Fatalf("encode CRMF request sequence: %v", err)
	}

	if _, err := fixture.provider.IssueCertificate(t.Context(), fixture.issueRequest(&certificateauthorityv1.CertificateAuthorityArtifact{
		Format: FormatRequestCRMFDER,
		Data:   request,
	})); err == nil {
		t.Fatal("expected multiple CRMF requests to be rejected")
	}
}

type requestIssuanceFixture struct {
	provider         *Provider
	authority        *certificateauthorityv1.CertificateAuthority
	root             *x509.Certificate
	issuer           *certificatev1.Certificate
	profile          *certificateprofilev1.CertificateProfile
	endEntity        *endentityv1.EndEntity
	endEntityProfile *endentityprofilev1.EndEntityProfile
	signer           *ecdsa.PrivateKey
}

func newRequestIssuanceFixture(t *testing.T) *requestIssuanceFixture {
	t.Helper()
	provider, err := NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	signer := newRequestTestKey(t)
	authority := newRequestTestAuthority(t, "OTPki request integration root")
	rootProfile := newRequestTestRootProfile(t)
	rootRequest, err := provider.CreateSigningRequest(t.Context(), &certificateauthority.CreateSigningRequestRequest{
		CertificateAuthority: authority,
		CertificateProfile:   rootProfile,
		Signer:               signer,
	})
	if err != nil {
		t.Fatalf("create root PKCS#10 request: %v", err)
	}
	issuer, err := provider.IssueCertificate(t.Context(), &certificateauthority.IssueCertificateRequest{
		CertificateAuthority: authority,
		CertificateProfile:   rootProfile,
		SigningRequest:       rootRequest,
		Signer:               signer,
	})
	if err != nil {
		t.Fatalf("issue root certificate: %v", err)
	}
	root, err := x509.ParseCertificate(issuer.GetCertificateChain()[0].GetData())
	if err != nil {
		t.Fatalf("parse root certificate: %v", err)
	}

	profileConfig, err := anypb.New(&x509v1.CertificateProfileConfig{
		SignatureAlgorithm:            x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256,
		AllowCsrSubjectDnOverride:     true,
		AllowCsrExtensionOverride:     true,
		UseKeyUsage:                   true,
		KeyUsageCritical:              true,
		KeyUsages:                     []x509pb.KeyUsage{x509pb.KeyUsage_KEY_USAGE_DIGITAL_SIGNATURE},
		UseExtendedKeyUsage:           true,
		ExtendedKeyUsages:             []x509pb.ExtKeyUsage{x509pb.ExtKeyUsage_EXT_KEY_USAGE_SERVER_AUTH},
		UseSubjectAlternativeName:     true,
		IncludeSubjectKeyIdentifier:   true,
		IncludeAuthorityKeyIdentifier: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	endEntityProfileConfig, err := anypb.New(&x509v1.EndEntityProfileConfig{
		SubjectDnAttributes: []*x509v1.EndEntityProfileSubjectDNAttribute{{
			AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
			Modifiable:    true,
		}},
		SubjectAlternativeNameAttributes: []*x509v1.EndEntityProfileSANAttribute{{
			AttributeType: x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME,
			Modifiable:    true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	return &requestIssuanceFixture{
		provider:  provider,
		authority: authority,
		root:      root,
		issuer:    issuer,
		profile: &certificateprofilev1.CertificateProfile{
			Purpose:          certificateprofilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ProviderId:       ID.String(),
			ProviderConfig:   profileConfig,
			ValidityDuration: durationpb.New(time.Hour),
		},
		endEntity:        &endentityv1.EndEntity{ProviderId: ID.String()},
		endEntityProfile: &endentityprofilev1.EndEntityProfile{ProviderId: ID.String(), ProviderConfig: endEntityProfileConfig},
		signer:           signer,
	}
}

func (fixture *requestIssuanceFixture) issue(t *testing.T, signingRequest *certificateauthorityv1.CertificateAuthorityArtifact) *certificatev1.Certificate {
	t.Helper()
	certificate, err := fixture.provider.IssueCertificate(t.Context(), fixture.issueRequest(signingRequest))
	if err != nil {
		t.Fatalf("issue %s request: %v", signingRequest.GetFormat(), err)
	}
	return certificate
}

func (fixture *requestIssuanceFixture) issueRequest(signingRequest *certificateauthorityv1.CertificateAuthorityArtifact) *certificateauthority.IssueCertificateRequest {
	return &certificateauthority.IssueCertificateRequest{
		CertificateAuthority: fixture.authority,
		CertificateProfile:   fixture.profile,
		EndEntity:            fixture.endEntity,
		EndEntityProfile:     fixture.endEntityProfile,
		SigningRequest:       signingRequest,
		IssuerCertificate:    fixture.issuer,
		Signer:               fixture.signer,
	}
}

func newRequestTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newRequestTestAuthority(t *testing.T, commonName string) *certificateauthorityv1.CertificateAuthority {
	t.Helper()
	config, err := anypb.New(&x509v1.AuthorityConfig{
		SubjectDnAttributes: []*x509pb.SubjectDNAttribute{{
			AttributeType:  x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
			AttributeValue: commonName,
		}},
		SignatureAlgorithm: x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &certificateauthorityv1.CertificateAuthority{ProviderId: ID.String(), ProviderConfig: config}
}

func newRequestTestRootProfile(t *testing.T) *certificateprofilev1.CertificateProfile {
	t.Helper()
	config, err := anypb.New(&x509v1.CertificateProfileConfig{
		SignatureAlgorithm:            x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256,
		UseKeyUsage:                   true,
		KeyUsages:                     []x509pb.KeyUsage{x509pb.KeyUsage_KEY_USAGE_CERT_SIGN, x509pb.KeyUsage_KEY_USAGE_CRL_SIGN},
		IncludeSubjectKeyIdentifier:   true,
		IncludeAuthorityKeyIdentifier: true,
		MaxPathLength:                 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &certificateprofilev1.CertificateProfile{
		Purpose:          certificateprofilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
		ProviderId:       ID.String(),
		ProviderConfig:   config,
		ValidityDuration: durationpb.New(365 * 24 * time.Hour),
	}
}

func createPKCS10Request(t *testing.T, signer *ecdsa.PrivateKey, commonName, dnsName string) []byte {
	t.Helper()
	request, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: commonName},
		DNSNames:           []string{dnsName},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}, signer)
	if err != nil {
		t.Fatalf("create PKCS#10 request: %v", err)
	}
	return request
}

func createHybridPKCS10Request(t *testing.T, signer, alternativeSigner *ecdsa.PrivateKey, commonName, dnsName string) []byte {
	t.Helper()
	request, err := x509.CreateCertificateRequestWithAltSigner(rand.Reader, &x509.CertificateRequest{
		Subject:                       pkix.Name{CommonName: commonName},
		DNSNames:                      []string{dnsName},
		SignatureAlgorithm:            x509.ECDSAWithSHA256,
		AlternativeSignatureAlgorithm: x509.ECDSAWithSHA256,
	}, signer, alternativeSigner)
	if err != nil {
		t.Fatalf("create hybrid PKCS#10 request: %v", err)
	}
	return request
}

func createPKCS10RequestWithAlternativePublicKey(t *testing.T, signer *ecdsa.PrivateKey, alternativePublicKey any, commonName, dnsName string) []byte {
	t.Helper()
	extension, err := alternativePublicKeyExtension(alternativePublicKey)
	if err != nil {
		t.Fatal(err)
	}
	request, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: commonName},
		DNSNames:           []string{dnsName},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		ExtraExtensions:    []pkix.Extension{*extension},
	}, signer)
	if err != nil {
		t.Fatalf("create PKCS#10 request with alternative public key: %v", err)
	}
	return request
}

func createCRMFRequest(t *testing.T, signer *ecdsa.PrivateKey, commonName, dnsName string) []byte {
	t.Helper()
	message := crmfRequestMessage(t, 1, signer.Public(), dnsName, commonName)
	request, err := asn1.Marshal([]crmf.CertReqMsg{message})
	if err != nil {
		t.Fatalf("encode CRMF request: %v", err)
	}
	return request
}

func crmfRequestMessage(t *testing.T, id int, publicKey any, dnsName, commonName string) crmf.CertReqMsg {
	t.Helper()
	publicKeyDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatalf("encode CRMF public key: %v", err)
	}
	var subjectPublicKey pkiutil.SubjectPublicKeyInfo
	if _, err := asn1.Unmarshal(publicKeyDER, &subjectPublicKey); err != nil {
		t.Fatalf("decode CRMF public key: %v", err)
	}
	subjectDER, err := asn1.Marshal(pkix.Name{CommonName: commonName}.ToRDNSequence())
	if err != nil {
		t.Fatalf("encode CRMF subject: %v", err)
	}
	sanExtension, err := buildSubjectAltNameExtension([]*x509pb.SANAttribute{{
		AttributeType:  x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME,
		AttributeValue: dnsName,
	}}, false)
	if err != nil {
		t.Fatalf("build CRMF SAN extension: %v", err)
	}
	return crmf.CertReqMsg{CertReq: crmf.CertRequest{
		CertReqID: id,
		CertTemplate: crmf.CertTemplate{
			Subject:    asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 5, IsCompound: true, Bytes: subjectDER},
			PublicKey:  subjectPublicKey,
			Extensions: []pkix.Extension{*sanExtension},
		},
	}}
}

func assertIssuedRequestCertificate(t *testing.T, issued *certificatev1.Certificate, root *x509.Certificate, publicKey any, commonName, dnsName string) {
	t.Helper()
	if len(issued.GetCertificateChain()) != 2 {
		t.Fatalf("issued certificate chain has %d certificates, want leaf and root", len(issued.GetCertificateChain()))
	}
	leaf, err := x509.ParseCertificate(issued.GetCertificateChain()[0].GetData())
	if err != nil {
		t.Fatalf("parse issued leaf: %v", err)
	}
	if leaf.Subject.CommonName != commonName {
		t.Fatalf("issued common name = %q, want %q", leaf.Subject.CommonName, commonName)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != dnsName {
		t.Fatalf("issued DNS names = %v, want [%s]", leaf.DNSNames, dnsName)
	}
	if !samePublicKey(leaf.PublicKey, publicKey) {
		t.Fatal("issued certificate public key does not match request public key")
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		t.Fatal("issued certificate is missing digital signature key usage")
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("issued extended key usage = %v, want server auth", leaf.ExtKeyUsage)
	}

	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:     dnsName,
		Roots:       roots,
		CurrentTime: leaf.NotBefore.Add(time.Second),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("verify issued certificate chain: %v", err)
	}
}
