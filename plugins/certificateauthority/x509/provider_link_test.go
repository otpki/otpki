package x509

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"slices"
	"testing"
	"time"

	stdx509 "github.com/otpki/iogo/crypto/x509"
	"github.com/stretchr/testify/require"

	"github.com/otpki/otpki-pkg/oids"
	certificatev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certificateprofilev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	"github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestCreateLinkCertificate(t *testing.T) {
	provider, err := NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authority := testX509Authority(t, "CN=Test Root")
	profile := testX509Profile(t)

	oldRequest, err := provider.CreateSigningRequest(context.Background(), &certificateauthority.CreateSigningRequestRequest{
		CertificateAuthority: authority, CertificateProfile: profile, Signer: rootKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	oldCertificate, err := provider.IssueCertificate(context.Background(), &certificateauthority.IssueCertificateRequest{
		CertificateAuthority: authority, CertificateProfile: profile, SigningRequest: oldRequest, Signer: rootKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	var authorityConfig x509v1.AuthorityConfig
	require.NoError(t, authority.GetProviderConfig().UnmarshalTo(&authorityConfig))
	authorityConfig.SignatureAlgorithm = x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA384
	authority.ProviderConfig, err = anypb.New(&authorityConfig)
	require.NoError(t, err)

	var cfg x509v1.CertificateProfileConfig
	require.NoError(t, profile.GetProviderConfig().UnmarshalTo(&cfg))
	cfg.SignatureAlgorithm = x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED
	cfg.CertificatePoliciesCritical = true
	cfg.CertificatePolicies = []*x509v1.CertificatePolicy{{
		Oid:         "1.2.3.4",
		UserNotices: []*x509v1.PolicyUserNotice{{ExplicitText: "Rollover policy"}},
	}}
	profile.ProviderConfig, err = anypb.New(&cfg)
	require.NoError(t, err)

	rolloverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newRequest, err := provider.CreateSigningRequest(context.Background(), &certificateauthority.CreateSigningRequestRequest{
		CertificateAuthority: authority, CertificateProfile: profile, Signer: rolloverKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	newCertificate, err := provider.IssueCertificate(context.Background(), &certificateauthority.IssueCertificateRequest{
		CertificateAuthority: authority, CertificateProfile: profile, SigningRequest: newRequest, Signer: rolloverKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	linkCertificate, err := provider.CreateLinkCertificate(context.Background(), &certificateauthority.CreateLinkCertificateRequest{
		CertificateAuthority: authority, CertificateProfile: profile,
		NewCertificate: newCertificate, PreviousCertificate: oldCertificate, Signer: rootKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(linkCertificate.GetCertificateChain()) == 0 {
		t.Fatal("x509 link certificate has no chain")
	}
	parsed, err := stdx509.ParseCertificate(linkCertificate.GetCertificateChain()[0].GetData())
	if err != nil {
		t.Fatal(err)
	}
	require.Equal(t, stdx509.ECDSAWithSHA384, parsed.SignatureAlgorithm)
	if !parsed.IsCA {
		t.Fatal("x509 link certificate is not a CA certificate")
	}
	oldX509, err := stdx509.ParseCertificate(oldCertificate.GetCertificateChain()[0].GetData())
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.CheckSignatureFrom(oldX509); err != nil {
		t.Fatalf("x509 link certificate signature verification failed: %v", err)
	}

	newX509, err := stdx509.ParseCertificate(newCertificate.GetCertificateChain()[0].GetData())
	require.NoError(t, err)
	isCertificatePolicies := func(ext pkix.Extension) bool { return ext.Id.Equal(oids.OidCertificatePolicies) }
	newPolicy := slices.IndexFunc(newX509.Extensions, isCertificatePolicies)
	linkPolicy := slices.IndexFunc(parsed.Extensions, isCertificatePolicies)
	require.NotEqual(t, -1, newPolicy)
	require.NotEqual(t, -1, linkPolicy)
	require.True(t, parsed.Extensions[linkPolicy].Critical)
	require.Equal(t, newX509.Extensions[newPolicy], parsed.Extensions[linkPolicy])

	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, missing := range []string{"new", "previous"} {
		t.Run("empty "+missing+" chain", func(t *testing.T) {
			request := &certificateauthority.CreateLinkCertificateRequest{
				CertificateAuthority: authority, CertificateProfile: profile,
				NewCertificate: newCertificate, PreviousCertificate: oldCertificate, Signer: rootKey,
			}
			if missing == "new" {
				request.NewCertificate = &certificatev1.Certificate{}
			} else {
				request.PreviousCertificate = &certificatev1.Certificate{}
			}
			if _, err := provider.CreateLinkCertificate(t.Context(), request); err == nil {
				t.Fatal("expected empty certificate chain to be rejected")
			}
		})
	}
	if _, err := provider.CreateLinkCertificate(context.Background(), &certificateauthority.CreateLinkCertificateRequest{
		CertificateAuthority: authority, CertificateProfile: profile,
		NewCertificate: newCertificate, PreviousCertificate: oldCertificate, Signer: wrongKey,
	}); err == nil {
		t.Fatal("expected x509 link certificate to reject wrong signer")
	}
}

func testX509Authority(t *testing.T, commonName string) *certificateauthorityv1.CertificateAuthority {
	t.Helper()
	cfg := &x509v1.AuthorityConfig{
		SubjectDnAttributes: []*x509pb.SubjectDNAttribute{
			{AttributeType: x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME, AttributeValue: commonName},
		},
		SignatureAlgorithm: x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256,
	}
	packed, err := anypb.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &certificateauthorityv1.CertificateAuthority{ProviderId: ID.String(), ProviderConfig: packed}
}

func testX509Profile(t *testing.T) *certificateprofilev1.CertificateProfile {
	t.Helper()
	cfg := &x509v1.CertificateProfileConfig{
		SignatureAlgorithm:            x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256,
		UseKeyUsage:                   true,
		KeyUsages:                     []x509pb.KeyUsage{x509pb.KeyUsage_KEY_USAGE_CERT_SIGN, x509pb.KeyUsage_KEY_USAGE_CRL_SIGN},
		IncludeSubjectKeyIdentifier:   true,
		IncludeAuthorityKeyIdentifier: true,
		MaxPathLength:                 0,
	}
	packed, err := anypb.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &certificateprofilev1.CertificateProfile{
		Purpose:          certificateprofilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
		ProviderId:       ID.String(),
		ProviderConfig:   packed,
		ValidityDuration: durationpb.New(365 * 24 * time.Hour),
	}
}
