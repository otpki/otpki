package otpki_test

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki-pkg/oids"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestOtherNameSAN(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)
		waitForTaskGenCrl(t, client, caID)
		hwTypeOid := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 52332, 2}
		hwSerial := "000D6FFFFE20C01C"
		hwModNameConcat := hwTypeOid.String() + ";" + hwSerial
		// Get a cert from a CSR:
		// Generate default profiles:
		certProfileConfig := &x509v1.CertificateProfileConfig{}
		require.NoError(t, cmn.X509CertificateProfileConfigAny(certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY).UnmarshalTo(certProfileConfig))
		certProfileConfig.UseSubjectAlternativeName = true
		certProfileConfig.SubjectAlternativeNameCritical = true
		certProfileProviderConfig, err := anypb.New(certProfileConfig)
		require.NoError(t, err)

		endEntityCertProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "TEST CERTIFICATE PROFILE - 1",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
			ProviderId:       "x509",
			ProviderConfig:   certProfileProviderConfig,
		})

		eeProfileConfig := &x509v1.EndEntityProfileConfig{}
		require.NoError(t, cmn.X509EndEntityProfileConfigAny().UnmarshalTo(eeProfileConfig))
		eeProfileConfig.SubjectAlternativeNameAttributes = []*x509v1.EndEntityProfileSANAttribute{{
			AttributeType:  x509pb.SANAttrType_SAN_ATTR_TYPE_HW_MODULE,
			AttributeValue: hwModNameConcat,
			Required:       true,
		}}
		eeProfileProviderConfig, err := anypb.New(eeProfileConfig)
		require.NoError(t, err)

		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "TEST EE PROFILE - 1",
			DefaultCertificateProfileId:   new(endEntityCertProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
			AllowedRequests:               3,
			ProviderId:                    "x509",
			ProviderConfig:                eeProfileProviderConfig,
		})

		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "one-shot-ee"}})
		response := cmn.CreateEnrollmentWithEndEntity(t, client, &enrollPB.EnrollmentRequest{
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		}, &eePB.EndEntity{
			LoginId:                "one-shot-enrollment",
			EndEntityProfileId:     eeProfileID.String(),
			CertificateProfileId:   endEntityCertProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})

		assert.NotEqual(t, uuid.Nil, response.EndEntity.GetIdUUID(), "create-and-enroll should create an end entity")
		require.NotEmpty(t, response.Certificate.CertificateChain, "create-and-enroll should issue a certificate")
		parsed, err := x509.ParseCertificate(response.Certificate.CertificateChain[0].Data)
		require.NoError(t, err)
		extIndex := slices.IndexFunc(parsed.Extensions, func(e pkix.Extension) bool {
			return e.Critical && e.Id.Equal(oids.OidSubjectAltName)
		})
		require.True(t, extIndex > -1)
		sanExt := parsed.Extensions[extIndex]
		var generalNames []asn1.RawValue
		_, err = asn1.Unmarshal(sanExt.Value, &generalNames)
		require.NoError(t, err)
		for _, name := range generalNames {
			require.False(t, name.Class != asn1.ClassContextSpecific || name.Tag != 0 || !name.IsCompound)
			// Marshal the bytes content of the name to a sequence
			sequence, err := asn1.Marshal(asn1.RawValue{
				Class:      asn1.ClassUniversal,
				Tag:        asn1.TagSequence,
				IsCompound: true,
				Bytes:      name.Bytes,
			})
			require.NoError(t, err)
			otherName := struct {
				ID    asn1.ObjectIdentifier
				Value asn1.RawValue `asn1:"explicit,tag:0"`
			}{}
			_, err = asn1.Unmarshal(sequence, &otherName)
			require.NoError(t, err)

			require.True(t, otherName.ID.Equal(oids.OidHardwareModuleName))
			hwModName := helpers.HwModuleName{}
			_, err = asn1.Unmarshal(otherName.Value.Bytes, &hwModName)
			require.NoError(t, err)
			assert.True(t, hwTypeOid.Equal(hwModName.HwType))
			assert.Equal(t, strings.ToUpper(hex.EncodeToString(hwModName.HwSerialNum)), hwSerial)
		}
	})
}

func TestOtherNameSANWithCSR(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)
		waitForTaskGenCrl(t, client, caID)
		hwTypeOid := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 52332, 2}
		hwSerial := "000D6FFFFE20C01C"
		serialHex, err := hex.DecodeString(hwSerial)
		require.NoError(t, err)
		hwModuleName := helpers.HwModuleName{
			HwType:      hwTypeOid,
			HwSerialNum: serialHex,
		}
		otherNames := []*helpers.OtherName{{
			TypeID:     oids.OidHardwareModuleName,
			Structured: hwModuleName,
		}}

		// Get a cert from a CSR:
		// Generate default profiles:
		certProfileConfig := &x509v1.CertificateProfileConfig{}
		require.NoError(t, cmn.X509CertificateProfileConfigAny(certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY).UnmarshalTo(certProfileConfig))
		certProfileConfig.UseSubjectAlternativeName = true
		certProfileConfig.SubjectAlternativeNameCritical = true
		certProfileConfig.AllowCsrExtensionOverride = true
		certProfileConfig.AllowCsrSubjectDnOverride = true
		certProfileProviderConfig, err := anypb.New(certProfileConfig)
		require.NoError(t, err)

		endEntityCertProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "TEST CERTIFICATE PROFILE - 1",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
			ProviderId:       "x509",
			ProviderConfig:   certProfileProviderConfig,
		})

		eeProfileConfig := &x509v1.EndEntityProfileConfig{}
		require.NoError(t, cmn.X509EndEntityProfileConfigAny().UnmarshalTo(eeProfileConfig))
		eeProfileProviderConfig, err := anypb.New(eeProfileConfig)
		require.NoError(t, err)

		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "TEST EE PROFILE - 1",
			DefaultCertificateProfileId:   new(endEntityCertProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
			AllowedRequests:               3,
			ProviderId:                    "x509",
			ProviderConfig:                eeProfileProviderConfig,
		})
		sanValue, err := helpers.BuildSubjectAltNameExtension(nil, nil, nil, nil, otherNames)
		require.NoError(t, err)
		csrTemplate := &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "one-shot-ee"},
			ExtraExtensions: []pkix.Extension{{
				Id:       oids.OidSubjectAltName,
				Value:    sanValue,
				Critical: true,
			}},
		}

		csr, _ := cmn.CreateCSR(t, csrTemplate)
		response := cmn.CreateEnrollmentWithEndEntity(t, client, &enrollPB.EnrollmentRequest{
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		}, &eePB.EndEntity{
			LoginId:                "one-shot-enrollment",
			EndEntityProfileId:     eeProfileID.String(),
			CertificateProfileId:   endEntityCertProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})

		assert.NotEqual(t, uuid.Nil, response.EndEntity.GetIdUUID(), "create-and-enroll should create an end entity")
		require.NotEmpty(t, response.Certificate.CertificateChain, "create-and-enroll should issue a certificate")
		parsed, err := x509.ParseCertificate(response.Certificate.CertificateChain[0].Data)
		require.NoError(t, err)
		extIndex := slices.IndexFunc(parsed.Extensions, func(e pkix.Extension) bool {
			return e.Critical && e.Id.Equal(oids.OidSubjectAltName)
		})
		require.True(t, extIndex > -1)
		sanExt := parsed.Extensions[extIndex]
		var generalNames []asn1.RawValue
		_, err = asn1.Unmarshal(sanExt.Value, &generalNames)
		require.NoError(t, err)
		for _, name := range generalNames {
			require.False(t, name.Class != asn1.ClassContextSpecific || name.Tag != 0 || !name.IsCompound)
			// Marshal the bytes content of the name to a sequence
			sequence, err := asn1.Marshal(asn1.RawValue{
				Class:      asn1.ClassUniversal,
				Tag:        asn1.TagSequence,
				IsCompound: true,
				Bytes:      name.Bytes,
			})
			require.NoError(t, err)
			otherName := struct {
				ID    asn1.ObjectIdentifier
				Value asn1.RawValue `asn1:"explicit,tag:0"`
			}{}
			_, err = asn1.Unmarshal(sequence, &otherName)
			require.NoError(t, err)

			require.True(t, otherName.ID.Equal(oids.OidHardwareModuleName))
			hwModName := helpers.HwModuleName{}
			_, err = asn1.Unmarshal(otherName.Value.Bytes, &hwModName)
			require.NoError(t, err)
			assert.True(t, hwTypeOid.Equal(hwModName.HwType))
			assert.Equal(t, strings.ToUpper(hex.EncodeToString(hwModName.HwSerialNum)), hwSerial)
		}
	})
}
