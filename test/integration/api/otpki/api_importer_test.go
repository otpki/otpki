package otpki_test

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/otpki/otpki-pkg/oids"
	authv1 "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	certificatev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	certificate_authorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certificate_profilev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	end_entityv1 "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	end_entity_profilev1 "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	keyv1 "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	key_storage_configv1 "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	x509v1 "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	importerPublicPB "github.com/otpki/otpki/gen/otpki/public/importer/v1"
	importerPublicPBConnect "github.com/otpki/otpki/gen/otpki/public/importer/v1/importerv1connect"
	key_driverv1 "github.com/otpki/otpki/gen/otpki/public/plugin/key_driver/v1"
	x509ca "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	softdbkmsv1 "github.com/otpki/otpki/plugins/keydriver/softdbkms/gen/otpki/public/plugin/key_driver/softdbkms/v1"
	"github.com/otpki/otpki/test/integration/api"
	"github.com/otpki/otpki/test/integration/api/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func parseTime(t *testing.T, iso8601 string) *timestamppb.Timestamp {
	t.Helper()
	ts, err := time.Parse(time.RFC3339, iso8601)
	require.NoError(t, err)
	return timestamppb.New(ts)
}

func decodeB64(t *testing.T, b64 string) []byte {
	t.Helper()
	bytes, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(t, err)
	return bytes
}

func serialDisplay(t *testing.T, b64 string) string {
	t.Helper()
	return hex.EncodeToString(decodeB64(t, b64))
}

func makeAny(t *testing.T, msg proto.Message) *anypb.Any {
	t.Helper()
	a, err := anypb.New(msg)
	require.NoError(t, err)
	return a
}

func TestImportExport(t *testing.T) {
	t.Parallel()
	data := makeImportExportData(t)
	rootID := data.CertificateAuthorities[0].GetId()
	data.CertificateAuthorities[0].CreatedAt = nil
	data.CertificateAuthorities[0].UpdatedAt = nil
	login := "CN=" + strings.Repeat("migration", 13)
	data.EndEntities[0].LoginId = login
	entityID := data.EndEntities[0].GetId()
	inputCert := data.Certificates[0]
	inputCert.SerialDisplay = "999"
	inputCert.SubjectDisplay = "wrong subject"

	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		importResp := common.ImportData(t, client, &data)
		assertImportResultCounts(t, importResp.GetResult(), &data, true)
		out := common.ExportData(t, client)
		assertExportDataCounts(t, out, &data)
		assert.Equal(t, out.ApprovalProfiles[0].Id, data.ApprovalProfiles[0].Id)

		authority := slices.IndexFunc(out.CertificateAuthorities, func(ca *certificate_authorityv1.CertificateAuthority) bool {
			return ca.GetId() == rootID
		})
		require.NotEqual(t, -1, authority)
		require.WithinDuration(t, time.Now(), out.CertificateAuthorities[authority].GetCreatedAt().AsTime(), time.Minute)
		entity := slices.IndexFunc(out.EndEntities, func(ee *end_entityv1.EndEntity) bool { return ee.GetId() == entityID })
		require.NotEqual(t, -1, entity)
		require.Equal(t, login, out.EndEntities[entity].GetLoginId())
		importedCert := slices.IndexFunc(out.Certificates, func(cert *certificatev1.Certificate) bool {
			return cert.GetId() == inputCert.GetId()
		})
		require.NotEqual(t, -1, importedCert)
		got := out.Certificates[importedCert]
		require.Equal(t, inputCert.GetCertificateChain()[0].GetData(), got.GetCertificateChain()[0].GetData())
		require.NotEqual(t, inputCert.GetSerialDisplay(), got.GetSerialDisplay())
		require.NotEqual(t, inputCert.GetSubjectDisplay(), got.GetSubjectDisplay())

		for _, eep := range data.EndEntityProfiles {
			matchIndex := slices.IndexFunc(out.EndEntityProfiles, func(exported *end_entity_profilev1.EndEntityProfile) bool {
				return exported.GetId() == eep.Id
			})
			require.NotEqual(t, -1, matchIndex, "End Entity Profile of id %s must be found in exported data", eep.Id)
			match := out.EndEntityProfiles[matchIndex]
			assert.Equal(t, eep.KeyRecoverable, match.KeyRecoverable)
			assert.Equal(t, eep.UseKeyRecoverable, match.UseKeyRecoverable)
			assert.Equal(t, eep.KeyRecoverableRequired, match.KeyRecoverableRequired)
		}
	})
}

func TestImportRejectsInvalidX509Data(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		importer := importerPublicPBConnect.NewImporterServiceClient(connect.NewClient(connecthttp.NewTransport(client.HTTPClient, client.BaseURLStr, connecthttp.WithReadMaxBytes(0))))
		for _, tc := range []struct {
			name, message string
			mutate        func(*importerv1.ExportData)
		}{
			{
				name: "malformed issuer URI", message: "leading or trailing whitespace",
				mutate: func(data *importerv1.ExportData) {
					authority := data.CertificateAuthorities[0]
					var config x509ca.AuthorityConfig
					require.NoError(t, authority.GetProviderConfig().UnmarshalTo(&config))
					config.IssuerUris = []string{" https://example.test/issuer.cer"}
					authority.ProviderConfig = makeAny(t, &config)
				},
			},
			{
				name: "unknown revocation reason", message: "unsupported x509 revocation reason",
				mutate: func(data *importerv1.ExportData) {
					data.Certificates[0].RevocationMetadata = &certificatev1.CertificateRevocationMetadata{
						RevocationReason: "unknown reason", RevokedAt: timestamppb.Now(),
					}
				},
			},
			{
				name: "invalid password generator", message: "password generation charset is required",
				mutate: func(data *importerv1.ExportData) {
					data.EndEntityProfiles[0].PasswordAutoGenerated = true
					data.EndEntityProfiles[0].PasswordGenerationCharset = 0
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				data := makeImportExportData(t)
				tc.mutate(&data)
				_, err := importer.ImportData(client.ConnectContext(t.Context()), &importerPublicPB.ImportDataRequest{
					Data: &data, Options: &importerv1.ImportOptions{DryRun: true},
				})
				require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
				require.ErrorContains(t, err, tc.message)
			})
		}
	})
}

func TestImportedCAContinuesCRLNumbering(t *testing.T) {
	t.Parallel()
	data := makeImportExportData(t)
	root := data.CertificateAuthorities[0]
	cfg := &x509ca.AuthorityConfig{}
	require.NoError(t, root.ProviderConfig.UnmarshalTo(cfg))
	cfg.InitialCrlNumbers = map[string]string{"": "1141"}
	// Generate CRLs manually so the scheduler cannot race the assertions.
	cfg.CrlValidityPeriod = nil
	root.ProviderConfig = makeAny(t, cfg)

	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		common.ImportData(t, client, &data)
		id := root.GetIdUUID()
		base := common.GenCrlAndParse(t, client, false, id)
		require.Equal(t, "1141", base.Number.String())

		delta := common.GenCrlAndParse(t, client, true, id)
		require.Equal(t, "1142", delta.Number.String())
		index := slices.IndexFunc(delta.Extensions, func(ext pkix.Extension) bool {
			return ext.Id.Equal(oids.OidDeltaCRLIndicator)
		})
		require.NotEqual(t, -1, index)
		var baseNumber *big.Int
		rest, err := asn1.Unmarshal(delta.Extensions[index].Value, &baseNumber)
		require.NoError(t, err)
		require.Empty(t, rest)
		require.Equal(t, base.Number, baseNumber)

		next := common.GenCrlAndParse(t, client, false, id)
		require.Equal(t, "1143", next.Number.String())
	})
}

func TestImportExportStream(t *testing.T) {
	t.Parallel()
	data := makeImportExportData(t)
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()

		importerClient := importerPublicPBConnect.NewImporterServiceClient(connect.NewClient(connecthttp.NewTransport(client.HTTPClient, client.BaseURLStr, connecthttp.WithReadMaxBytes(0))))
		firstChunk, secondChunk := splitExportDataForStream(t, &data)

		importStream, err := importerClient.ImportDataStream(client.ConnectContext(t.Context()))
		if err != nil {
			t.Fatal(err)
		}
		require.NoError(t, importStream.Send(&importerPublicPB.ImportDataStreamRequest{Data: firstChunk}))
		require.NoError(t, importStream.Send(&importerPublicPB.ImportDataStreamRequest{Data: secondChunk}))
		importResp, err := importStream.CloseAndReceive()
		require.NoError(t, err)
		require.NotNil(t, importResp.GetResult())
		assertImportResultCounts(t, importResp.GetResult(), &data, true)

		exportReq := &importerPublicPB.ExportDataStreamRequest{ChunkSize: 1024}
		exportStream, err := importerClient.ExportDataStream(client.ConnectContext(t.Context()), exportReq)
		require.NoError(t, err)

		out := &importerv1.ExportData{}
		chunkCount := 0
		var streamErr error
		for {
			msg, err := exportStream.Receive()
			if err != nil {
				streamErr = err
				break
			}
			chunkCount++
			proto.Merge(out, msg.GetData())
		}
		if errors.Is(streamErr, io.EOF) {
			streamErr = nil
		}
		require.NoError(t, streamErr)
		assert.Greater(t, chunkCount, 1)
		assertExportDataCounts(t, out, &data)

		rawReq := &importerPublicPB.ExportDataRawStreamRequest{ChunkSize: 1024}
		rawStream, err := importerClient.ExportDataRawStream(client.ConnectContext(t.Context()), rawReq)
		require.NoError(t, err)
		var raw []byte
		rawChunkCount := 0
		var rawStreamErr error
		for {
			msg, err := rawStream.Receive()
			if err != nil {
				rawStreamErr = err
				break
			}
			rawChunkCount++
			raw = append(raw, msg.GetData()...)
		}
		if errors.Is(rawStreamErr, io.EOF) {
			rawStreamErr = nil
		}
		require.NoError(t, rawStreamErr)
		assert.Greater(t, rawChunkCount, 1)
		require.NotEmpty(t, raw)

		rawImportStream, err := importerClient.ImportDataRawStream(client.ConnectContext(t.Context()))
		if err != nil {
			t.Fatal(err)
		}
		require.NoError(t, rawImportStream.Send(&importerPublicPB.ImportDataRawStreamRequest{
			Data: raw[:len(raw)/2],
			Options: &importerv1.ImportOptions{
				DryRun:           true,
				ConflictStrategy: importerv1.ConflictStrategy_CONFLICT_STRATEGY_SKIP,
			},
		}))
		require.NoError(t, rawImportStream.Send(&importerPublicPB.ImportDataRawStreamRequest{Data: raw[len(raw)/2:]}))
		rawImportResp, err := rawImportStream.CloseAndReceive()
		require.NoError(t, err)
		require.True(t, rawImportResp.GetResult().GetDryRun())
		assertImportResultCounts(t, rawImportResp.GetResult(), out, false)

		multipartResp := importRawMultipart(t, client, raw)
		require.True(t, multipartResp.GetResult().GetDryRun())
		assertImportResultCounts(t, multipartResp.GetResult(), out, false)

		rawHTTPResp := importRawHTTP(t, client, raw)
		require.True(t, rawHTTPResp.GetResult().GetDryRun())
		assertImportResultCounts(t, rawHTTPResp.GetResult(), out, false)

		unauthReq := &importerPublicPB.ExportDataStreamRequest{ChunkSize: 1024}
		unauthStream, err := importerClient.ExportDataStream(context.Background(), unauthReq)
		if err == nil {
			var streamErr error
			for {
				_, err := unauthStream.Receive()
				if err != nil {
					streamErr = err
					break
				}
			}
			if errors.Is(streamErr, io.EOF) {
				streamErr = nil
			}
			err = streamErr
		}
		require.Error(t, err)
		assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	})
}

func importRawHTTP(t *testing.T, client *api.Client, raw []byte) *importerPublicPB.ImportDataRawResponse {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		client.BaseURLStr+"/v1/issuance/importer/import/raw?options.dry_run=true&options.conflict_strategy=CONFLICT_STRATEGY_SKIP", bytes.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	client.SetAuthHeaders(req.Header)
	resp, err := client.HTTPClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	api.CheckResponse(t, resp, body, http.StatusOK)
	return common.UnmarshalAnyProto[*importerPublicPB.ImportDataRawResponse](t, body)
}

func importRawMultipart(t *testing.T, client *api.Client, raw []byte) *importerPublicPB.ImportDataRawResponse {
	t.Helper()

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("attachment", "import.json")
	require.NoError(t, err)
	_, err = part.Write(raw)
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	req, err := http.NewRequest(
		http.MethodPost,
		client.BaseURLStr+"/v1/issuance/importer/import/raw/multipart?options.dry_run=true&options.conflict_strategy=CONFLICT_STRATEGY_SKIP",
		&body,
	)
	require.NoError(t, err)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	client.SetAuthHeaders(req.Header)

	resp, err := client.HTTPClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	api.CheckResponse(t, resp, respBody, http.StatusOK)
	return common.UnmarshalAnyProto[*importerPublicPB.ImportDataRawResponse](t, respBody)
}

func makeImportExportData(t *testing.T) importerv1.ExportData {
	t.Helper()
	return importerv1.ExportData{
		ApprovalProfiles: []*authv1.ApprovalProfile{{
			Id:                   "46a4bbf2-0b0e-4ac2-a2ef-4c93945a57a4",
			CreatedAt:            parseTime(t, "2026-06-05T17:30:26.822186Z"),
			Name:                 "TestApprovalProfile",
			NumApprovalsRequired: 1,
			UpdatedAt:            parseTime(t, "2026-06-05T17:30:26.822186Z"),
			ApproverRoleIds:      []string{"fd636d18-38f6-4b92-9b2c-5c964d737eb7"},
		}},
		CertificateAuthorities: []*certificate_authorityv1.CertificateAuthority{
			{
				Id:                   "c2b74873-1c32-47fd-8983-78d4acc18016",
				Name:                 "Root CA",
				Status:               certificate_authorityv1.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE,
				KeyId:                new("5717455a-5852-4b97-b611-33407476187a"),
				Issuer:               certificate_authorityv1.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
				CertificateProfileId: "0cc944f0-076f-4785-8e52-5232560e732b",
				CreatedAt:            parseTime(t, "2026-06-05T17:30:26.946912Z"),
				UpdatedAt:            parseTime(t, "2026-06-05T17:30:26.946912Z"),
				ProviderId:           "x509",
				ProviderConfig: makeAny(t, &x509ca.AuthorityConfig{
					SubjectDnAttributes: []*x509v1.SubjectDNAttribute{{
						AttributeType:  x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
						AttributeValue: "RootCA",
					}},
					SignatureAlgorithm: x509v1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256,
					CrlValidityPeriod:  durationpb.New(time.Second * 1440),
				}),
			},
			{
				Id:                           "a13a22b5-7fdb-4a06-a113-f60395a4ddc8",
				Name:                         "Sub CA",
				Status:                       certificate_authorityv1.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE,
				KeyId:                        new("b4633875-1ea7-4123-b016-99e28acdbcc3"),
				Issuer:                       certificate_authorityv1.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_MANAGED_CA,
				IssuerCertificateAuthorityId: new("c2b74873-1c32-47fd-8983-78d4acc18016"),
				CertificateProfileId:         "72fe6ea9-c089-4fc0-a5bf-7465d210bec0",
				CreatedAt:                    parseTime(t, "2026-06-05T17:30:26.968986Z"),
				UpdatedAt:                    parseTime(t, "2026-06-05T17:30:26.968986Z"),
				ProviderId:                   "x509",
				ProviderConfig: makeAny(t, &x509ca.AuthorityConfig{
					SubjectDnAttributes: []*x509v1.SubjectDNAttribute{{
						AttributeType:  x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
						AttributeValue: "SubCA",
					}},
					SignatureAlgorithm: x509v1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256,
					CrlValidityPeriod:  durationpb.New(time.Second * 300),
				}),
			},
		},
		CertificateProfiles: []*certificate_profilev1.CertificateProfile{
			{
				Id:               "0cc944f0-076f-4785-8e52-5232560e732b",
				Name:             "RootCA Profile",
				Description:      "Generated with seed script",
				Purpose:          certificate_profilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
				CreatedAt:        parseTime(t, "2026-06-05T17:30:26.921092Z"),
				UpdatedAt:        parseTime(t, "2026-06-05T17:30:26.921092Z"),
				ValidityDuration: durationpb.New(time.Second * 31536000),
				ProviderId:       "x509",
				ProviderConfig: makeAny(t, &x509ca.CertificateProfileConfig{
					BasicConstraintsValid:         true,
					MaxPathLength:                 1,
					IncludeAuthorityKeyIdentifier: true,
					UseKeyUsage:                   true,
					KeyUsageCritical:              true,
					KeyUsages: []x509v1.KeyUsage{
						x509v1.KeyUsage_KEY_USAGE_CERT_SIGN,
						x509v1.KeyUsage_KEY_USAGE_CRL_SIGN,
					},
				}),
			},
			{
				Id:               "72fe6ea9-c089-4fc0-a5bf-7465d210bec0",
				Name:             "SubCA Profile",
				Description:      "Generated with seed script",
				Purpose:          certificate_profilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_SUB_CA,
				CreatedAt:        parseTime(t, "2026-06-05T17:30:26.924218Z"),
				UpdatedAt:        parseTime(t, "2026-06-05T17:30:26.924218Z"),
				ValidityDuration: durationpb.New(time.Second * 15552000),
				ProviderId:       "x509",
				ProviderConfig: makeAny(t, &x509ca.CertificateProfileConfig{
					BasicConstraintsValid:         true,
					MaxPathLength:                 1,
					IncludeAuthorityKeyIdentifier: true,
					UseKeyUsage:                   true,
					KeyUsageCritical:              true,
					KeyUsages: []x509v1.KeyUsage{
						x509v1.KeyUsage_KEY_USAGE_CERT_SIGN,
						x509v1.KeyUsage_KEY_USAGE_CRL_SIGN,
					},
				}),
			},
			{
				Id:               "9ccbc361-55a3-4dd9-8b42-79b6548dff43",
				Name:             "Seeded CertProfile0",
				Description:      "Generated with seed script",
				Purpose:          certificate_profilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				CreatedAt:        parseTime(t, "2026-06-05T17:30:27.311313Z"),
				UpdatedAt:        parseTime(t, "2026-06-05T17:30:27.311313Z"),
				ValidityDuration: durationpb.New(time.Second * 7200),
				ProviderId:       "x509",
				ProviderConfig: makeAny(t, &x509ca.CertificateProfileConfig{
					UseKeyUsage:      true,
					KeyUsageCritical: true,
					KeyUsages: []x509v1.KeyUsage{
						x509v1.KeyUsage_KEY_USAGE_DIGITAL_SIGNATURE,
						x509v1.KeyUsage_KEY_USAGE_KEY_ENCIPHERMENT,
					},
				}),
			},
			{
				Id:                                "bccda9df-ac3e-45ea-adf6-a2a3c0dd10c7",
				Name:                              "EE Cert Profile",
				Description:                       "Generated with seed script",
				Purpose:                           certificate_profilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				CreatedAt:                         parseTime(t, "2026-06-05T17:30:26.926498Z"),
				UpdatedAt:                         parseTime(t, "2026-06-05T17:30:26.926498Z"),
				ValidityDuration:                  durationpb.New(time.Second * 3888000),
				AddEditEndEntityApprovalProfileId: new("46a4bbf2-0b0e-4ac2-a2ef-4c93945a57a4"),
				ProviderId:                        "x509",
				ProviderConfig: makeAny(t, &x509ca.CertificateProfileConfig{
					UseKeyUsage:      true,
					KeyUsageCritical: true,
					KeyUsages: []x509v1.KeyUsage{
						x509v1.KeyUsage_KEY_USAGE_DIGITAL_SIGNATURE,
						x509v1.KeyUsage_KEY_USAGE_KEY_ENCIPHERMENT,
					},
				}),
			},
			{
				Id:               "c70d9093-59a8-4d85-899f-6e47a5a59f13",
				Name:             "Seeded Profile",
				Description:      "Generated with seed script",
				Purpose:          certificate_profilev1.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
				CreatedAt:        parseTime(t, "2026-06-05T17:30:27.364732Z"),
				UpdatedAt:        parseTime(t, "2026-06-05T17:30:27.364732Z"),
				ValidityDuration: durationpb.New(time.Second * 7200),
				ProviderId:       "x509",
				ProviderConfig: makeAny(t, &x509ca.CertificateProfileConfig{
					UseKeyUsage:      true,
					KeyUsageCritical: true,
					KeyUsages: []x509v1.KeyUsage{
						x509v1.KeyUsage_KEY_USAGE_DIGITAL_SIGNATURE,
						x509v1.KeyUsage_KEY_USAGE_KEY_ENCIPHERMENT,
					},
				}),
			},
		},
		Certificates: []*certificatev1.Certificate{
			{
				Id:         "e7bcc006-2cb1-4b0e-ab31-e616e9ddb653",
				ProviderId: "x509",
				ProviderMetadata: makeAny(t, &x509ca.CertificateMetadata{
					SerialNumber:       decodeB64(t, "MdHKY6Q53o2ptWLb3KM/sA=="),
					IsCa:               true,
					SignatureAlgorithm: x509v1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256,
					KeyUsages: []x509v1.KeyUsage{
						x509v1.KeyUsage_KEY_USAGE_CERT_SIGN,
						x509v1.KeyUsage_KEY_USAGE_CRL_SIGN,
					},
				}),
				CertificateChain: []*certificate_authorityv1.CertificateAuthorityArtifact{{
					Format: "x509-der",
					Data:   decodeB64(t, "MIIBYjCCAQigAwIBAgIQMdHKY6Q53o2ptWLb3KM/sDAKBggqhkjOPQQDAjARMQ8wDQYDVQQDEwZSb290Q0EwHhcNMjYwNjA1MTcyMDI2WhcNMjcwNjA1MTcyMDI2WjARMQ8wDQYDVQQDEwZSb290Q0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARbOE8i+laAXJytkn2UcuSK+xDtBR+beyMtZeBVkRcttvY3BlTet0glEFsty3L623M22IuxsG9QY40VgHfK9gaxo0IwQDASBgNVHRMBAf8ECDAGAQH/AgEBMB0GA1UdDgQWBBTQsMgPoqwgidbFkGLlGCI1kfPOkzALBgNVHQ8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIhAP3wF/faln+eIQ6iB7VaVl/5e1KwnLwWDtwr03rTKNOnAiAb1BMsEZQmgvgiap128tcsRfm24uKvchApKQiMEFaI1Q=="),
				}},
				DisplayName:    "CN=RootCA",
				SerialDisplay:  serialDisplay(t, "MdHKY6Q53o2ptWLb3KM/sA=="),
				SubjectDisplay: "CN=RootCA",
				IssuerDisplay:  "CN=RootCA",
				NotBefore:      parseTime(t, "2026-06-05T17:20:26Z"),
				NotAfter:       parseTime(t, "2027-06-05T17:20:26Z"),
				CreatedAt:      parseTime(t, "2026-06-05T17:30:26.953449Z"),
				UpdatedAt:      parseTime(t, "2026-06-05T17:30:26.953449Z"),
				IssuanceMetadata: &certificatev1.CertificateIssuanceMetadata{
					IssuedFromCertificateProfileId: "0cc944f0-076f-4785-8e52-5232560e732b",
					IssuedByCertificateAuthorityId: "c2b74873-1c32-47fd-8983-78d4acc18016",
					IssuedByKeyId:                  "5717455a-5852-4b97-b611-33407476187a",
					ProtocolUsed:                   certificatev1.IssuingProtocol_ISSUING_PROTOCOL_API,
				},
				AuthorityMetadata: &certificatev1.CertificateAuthorityMetadata{
					CertificateAuthorityId: "c2b74873-1c32-47fd-8983-78d4acc18016",
					Generation:             1,
					KeyId:                  "5717455a-5852-4b97-b611-33407476187a",
					ActivatedAt:            parseTime(t, "2026-06-05T17:30:26.953449Z"),
				},
			},
			{
				Id:         "2a962df5-dfa0-48be-8a0b-27b10e029e8e",
				ProviderId: "x509",
				ProviderMetadata: makeAny(t, &x509ca.CertificateMetadata{
					SerialNumber:       decodeB64(t, "X8bidlCxQ8O1vxPEZJAdeg=="),
					IsCa:               true,
					SignatureAlgorithm: x509v1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256,
					KeyUsages: []x509v1.KeyUsage{
						x509v1.KeyUsage_KEY_USAGE_CERT_SIGN,
						x509v1.KeyUsage_KEY_USAGE_CRL_SIGN,
					},
				}),
				CertificateChain: []*certificate_authorityv1.CertificateAuthorityArtifact{
					{
						Format: "x509-der",
						Data:   decodeB64(t, "MIIBXjCCAQSgAwIBAgIQX8bidlCxQ8O1vxPEZJAdejAKBggqhkjOPQQDAjARMQ8wDQYDVQQDEwZSb290Q0EwHhcNMjYwNjA1MTcyMDI2WhcNMjYxMjAyMTcyMDI2WjAQMQ4wDAYDVQQDEwVTdWJDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABP2TxbLGgmHISZz0OuX77QqqWcrxSeC1yYzKTASRkA0VHQE1QYPayvZNnt3TSY7ggFgLtXvX7aD7frQL0+dxDwujPzA9MA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFP8X40bzWp/fQPaHnDW5WyQVyPJgMAsGA1UdDwQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiEA6OunwW67AqHf8ZDGfI7vCp6Imw+/TaLldgYJY3swbSECID1mXlxYOUzknxxf0SOka87QYmdOiV+9Gl+q8ihnfBjy"),
					},
					{
						Format: "x509-der",
						Data:   decodeB64(t, "MIIBYjCCAQigAwIBAgIQMdHKY6Q53o2ptWLb3KM/sDAKBggqhkjOPQQDAjARMQ8wDQYDVQQDEwZSb290Q0EwHhcNMjYwNjA1MTcyMDI2WhcNMjcwNjA1MTcyMDI2WjARMQ8wDQYDVQQDEwZSb290Q0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARbOE8i+laAXJytkn2UcuSK+xDtBR+beyMtZeBVkRcttvY3BlTet0glEFsty3L623M22IuxsG9QY40VgHfK9gaxo0IwQDASBgNVHRMBAf8ECDAGAQH/AgEBMB0GA1UdDgQWBBTQsMgPoqwgidbFkGLlGCI1kfPOkzALBgNVHQ8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIhAP3wF/faln+eIQ6iB7VaVl/5e1KwnLwWDtwr03rTKNOnAiAb1BMsEZQmgvgiap128tcsRfm24uKvchApKQiMEFaI1Q=="),
					},
				},
				DisplayName:    "CN=SubCA",
				SerialDisplay:  serialDisplay(t, "X8bidlCxQ8O1vxPEZJAdeg=="),
				SubjectDisplay: "CN=SubCA",
				IssuerDisplay:  "CN=RootCA",
				NotBefore:      parseTime(t, "2026-06-05T17:20:26Z"),
				NotAfter:       parseTime(t, "2026-12-02T17:20:26Z"),
				CreatedAt:      parseTime(t, "2026-06-05T17:30:26.975340Z"),
				UpdatedAt:      parseTime(t, "2026-06-05T17:30:26.975340Z"),
				IssuanceMetadata: &certificatev1.CertificateIssuanceMetadata{
					IssuedFromCertificateProfileId: "72fe6ea9-c089-4fc0-a5bf-7465d210bec0",
					IssuedByCertificateAuthorityId: "c2b74873-1c32-47fd-8983-78d4acc18016",
					IssuedByKeyId:                  "5717455a-5852-4b97-b611-33407476187a",
					IssuerCertificateId:            new("e7bcc006-2cb1-4b0e-ab31-e616e9ddb653"),
					ProtocolUsed:                   certificatev1.IssuingProtocol_ISSUING_PROTOCOL_API,
				},
				AuthorityMetadata: &certificatev1.CertificateAuthorityMetadata{
					CertificateAuthorityId: "a13a22b5-7fdb-4a06-a113-f60395a4ddc8",
					Generation:             1,
					KeyId:                  "b4633875-1ea7-4123-b016-99e28acdbcc3",
					ActivatedAt:            parseTime(t, "2026-06-05T17:30:26.975340Z"),
				},
			},
			{
				Id:         "ea90c8aa-8d5b-4e88-9566-74d6b88b0400",
				ProviderId: "x509",
				ProviderMetadata: makeAny(t, &x509ca.CertificateMetadata{
					SerialNumber:       decodeB64(t, "afs3DXtmse8tqb80+BK+hg=="),
					SignatureAlgorithm: x509v1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256,
					KeyUsages: []x509v1.KeyUsage{
						x509v1.KeyUsage_KEY_USAGE_DIGITAL_SIGNATURE,
					},
				}),
				CertificateChain: []*certificate_authorityv1.CertificateAuthorityArtifact{
					{
						Format: "x509-der",
						Data:   decodeB64(t, "MIIBKDCBz6ADAgECAhBp+zcNe2ax7y2pvzT4Er6GMAoGCCqGSM49BAMCMBAxDjAMBgNVBAMTBVN1YkNBMB4XDTI2MDYwNTE3MjAyN1oXDTI2MDYwNTE5MjAyN1owHTEbMBkGA1UEAxMSQWNtZSBFRSBwcm9maWxlIENOMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAESX+qAhuM4LSQyhMGqF6R+FG5J6JA9uhLDYrLHETK3Rhkv3kZaIzDCD09h2Fk7UlHhyCicA9VvZdCOsMP8H2UvTAKBggqhkjOPQQDAgNIADBFAiBisT8sgVaP1kgOwa2PX220LdzLJIZQf/6l/LLJBdPDyAIhAKR4rtEMVLu2fwM/9DksyPlCmIlAOvdKhMQgZV94U7OH"),
					},
					{
						Format: "x509-der",
						Data:   decodeB64(t, "MIIBXjCCAQSgAwIBAgIQX8bidlCxQ8O1vxPEZJAdejAKBggqhkjOPQQDAjARMQ8wDQYDVQQDEwZSb290Q0EwHhcNMjYwNjA1MTcyMDI2WhcNMjYxMjAyMTcyMDI2WjAQMQ4wDAYDVQQDEwVTdWJDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABP2TxbLGgmHISZz0OuX77QqqWcrxSeC1yYzKTASRkA0VHQE1QYPayvZNnt3TSY7ggFgLtXvX7aD7frQL0+dxDwujPzA9MA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFP8X40bzWp/fQPaHnDW5WyQVyPJgMAsGA1UdDwQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiEA6OunwW67AqHf8ZDGfI7vCp6Imw+/TaLldgYJY3swbSECID1mXlxYOUzknxxf0SOka87QYmdOiV+9Gl+q8ihnfBjy"),
					},
					{
						Format: "x509-der",
						Data:   decodeB64(t, "MIIBYjCCAQigAwIBAgIQMdHKY6Q53o2ptWLb3KM/sDAKBggqhkjOPQQDAjARMQ8wDQYDVQQDEwZSb290Q0EwHhcNMjYwNjA1MTcyMDI2WhcNMjcwNjA1MTcyMDI2WjARMQ8wDQYDVQQDEwZSb290Q0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARbOE8i+laAXJytkn2UcuSK+xDtBR+beyMtZeBVkRcttvY3BlTet0glEFsty3L623M22IuxsG9QY40VgHfK9gaxo0IwQDASBgNVHRMBAf8ECDAGAQH/AgEBMB0GA1UdDgQWBBTQsMgPoqwgidbFkGLlGCI1kfPOkzALBgNVHQ8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIhAP3wF/faln+eIQ6iB7VaVl/5e1KwnLwWDtwr03rTKNOnAiAb1BMsEZQmgvgiap128tcsRfm24uKvchApKQiMEFaI1Q=="),
					},
				},
				DisplayName:    "CN=Acme EE profile CN",
				SerialDisplay:  serialDisplay(t, "afs3DXtmse8tqb80+BK+hg=="),
				SubjectDisplay: "CN=Acme EE profile CN",
				IssuerDisplay:  "CN=SubCA",
				NotBefore:      parseTime(t, "2026-06-05T17:20:27Z"),
				NotAfter:       parseTime(t, "2026-06-05T19:20:27Z"),
				CreatedAt:      parseTime(t, "2026-06-05T17:30:27.486512Z"),
				UpdatedAt:      parseTime(t, "2026-06-05T17:30:27.486512Z"),
				IssuanceMetadata: &certificatev1.CertificateIssuanceMetadata{
					IssuedFromCertificateProfileId: "c70d9093-59a8-4d85-899f-6e47a5a59f13",
					EndEntityId:                    new("f4b2bd58-065f-40c4-bc85-085b91f064d0"),
					IssuedByCertificateAuthorityId: "a13a22b5-7fdb-4a06-a113-f60395a4ddc8",
					IssuedByKeyId:                  "b4633875-1ea7-4123-b016-99e28acdbcc3",
					IssuerCertificateId:            new("2a962df5-dfa0-48be-8a0b-27b10e029e8e"),
					ProtocolUsed:                   certificatev1.IssuingProtocol_ISSUING_PROTOCOL_ACME,
				},
			},
		},
		EndEntities: []*end_entityv1.EndEntity{
			{
				Id:                     "4221b81d-6eb9-48a1-ae7c-e667e3bbb48e",
				LoginId:                "ubCA EE",
				Password:               "$argon2id$v=19$m=65536,t=3,p=4$D1pU3DJfYPhpuVlG+kcI7g$sDceUSR4F7RZani1JkJCDD26yidIdSQCjWa/um2SYpo",
				Status:                 end_entityv1.EndEntityStatus_END_ENTITY_STATUS_NEW,
				Description:            "Generated with script",
				CertificateAuthorityId: "a13a22b5-7fdb-4a06-a113-f60395a4ddc8",
				CertificateProfileId:   "bccda9df-ac3e-45ea-adf6-a2a3c0dd10c7",
				EndEntityProfileId:     "9139d7c2-fcbc-49f7-b488-c1280b59392d",
				CreatedAt:              parseTime(t, "2026-06-05T17:30:27.057960Z"),
				UpdatedAt:              parseTime(t, "2026-06-05T17:30:27.057960Z"),
				ProviderId:             "x509",
				ProviderConfig: makeAny(t, &x509ca.EndEntityConfig{
					SubjectDnAttributes: []*x509v1.SubjectDNAttribute{{
						AttributeType:  x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
						AttributeValue: "subca ee CN",
					}},
				}),
			},
			{
				Id:                     "96d2e294-69f8-443f-ac9a-6fca65da179c",
				LoginId:                "SeededAcmeEE",
				Password:               "$argon2id$v=19$m=65536,t=3,p=4$Pu/674xVUEFUb68I2RagoQ$gc4SytPLBuUKOeHXNOorQF8Wt3wFWhOeqdnDbtutltU",
				Status:                 end_entityv1.EndEntityStatus_END_ENTITY_STATUS_NEW,
				Description:            "Generated with script",
				CertificateAuthorityId: "a13a22b5-7fdb-4a06-a113-f60395a4ddc8",
				CertificateProfileId:   "c70d9093-59a8-4d85-899f-6e47a5a59f13",
				EndEntityProfileId:     "ef9ad301-ad12-477c-a8a7-f6519ae76695",
				CreatedAt:              parseTime(t, "2026-06-05T17:30:27.406301Z"),
				UpdatedAt:              parseTime(t, "2026-06-05T17:30:27.406301Z"),
				ProviderId:             "x509",
				ProviderConfig: makeAny(t, &x509ca.EndEntityConfig{
					SubjectDnAttributes: []*x509v1.SubjectDNAttribute{{
						AttributeType:  x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
						AttributeValue: "Acme EE profile CN",
					}},
				}),
			},
			{
				Id:                     "cbdc9960-770b-4b07-ae26-c026c0f0705f",
				LoginId:                "SeededEE0",
				Password:               "$argon2id$v=19$m=65536,t=3,p=4$yqYxDvimrSpqdSeQ6/ZViw$VmrsB7gNPF05bMg1gpyL+bOowdB+7PrkqJ2hyk2gufo",
				Status:                 end_entityv1.EndEntityStatus_END_ENTITY_STATUS_NEW,
				Description:            "Generated with script",
				CertificateAuthorityId: "a13a22b5-7fdb-4a06-a113-f60395a4ddc8",
				CertificateProfileId:   "9ccbc361-55a3-4dd9-8b42-79b6548dff43",
				EndEntityProfileId:     "13172227-aad4-4017-8a13-d2e5025e2db4",
				CreatedAt:              parseTime(t, "2026-06-05T17:30:27.358964Z"),
				UpdatedAt:              parseTime(t, "2026-06-05T17:30:27.358964Z"),
				ProviderId:             "x509",
				ProviderConfig: makeAny(t, &x509ca.EndEntityConfig{
					SubjectDnAttributes: []*x509v1.SubjectDNAttribute{{
						AttributeType:  x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
						AttributeValue: "Seeding EE profile CN",
					}},
				}),
			},
			{
				Id:                     "f4b2bd58-065f-40c4-bc85-085b91f064d0",
				LoginId:                "NewEE for EnrollReq0",
				Password:               "$argon2id$v=19$m=65536,t=3,p=4$NtrhRq3ed8m2ueQwUfu+tQ$wiUS63AOFlE8mSumzwMLuOGpVgYpSgPCjfCWKYUh8uA",
				Status:                 end_entityv1.EndEntityStatus_END_ENTITY_STATUS_GENERATED,
				Description:            "Generated with script",
				CertificateAuthorityId: "a13a22b5-7fdb-4a06-a113-f60395a4ddc8",
				CertificateProfileId:   "c70d9093-59a8-4d85-899f-6e47a5a59f13",
				EndEntityProfileId:     "ef9ad301-ad12-477c-a8a7-f6519ae76695",
				CreatedAt:              parseTime(t, "2026-06-05T17:30:27.466334Z"),
				UpdatedAt:              parseTime(t, "2026-06-05T17:30:27.466334Z"),
				ProviderId:             "x509",
				ProviderConfig: makeAny(t, &x509ca.EndEntityConfig{
					SubjectDnAttributes: []*x509v1.SubjectDNAttribute{{
						AttributeType:  x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
						AttributeValue: "Acme EE profile CN",
					}},
				}),
			},
		},
		EndEntityProfiles: []*end_entity_profilev1.EndEntityProfile{
			{
				Id:                               "13172227-aad4-4017-8a13-d2e5025e2db4",
				Description:                      "Generated with script",
				Name:                             "Seeded EndEntity Profile0",
				CreatedAt:                        parseTime(t, "2026-06-05T17:30:27.314129Z"),
				UpdatedAt:                        parseTime(t, "2026-06-05T17:30:27.314129Z"),
				UseEmail:                         true,
				EmailDomain:                      "no.com",
				AllowedRequests:                  1,
				DefaultCertificateAuthorityId:    new("a13a22b5-7fdb-4a06-a113-f60395a4ddc8"),
				DefaultCertificateProfileId:      new("9ccbc361-55a3-4dd9-8b42-79b6548dff43"),
				AvailableCertificateAuthorityIds: []string{"a13a22b5-7fdb-4a06-a113-f60395a4ddc8"},
				AvailableCertificateProfileIds:   []string{"9ccbc361-55a3-4dd9-8b42-79b6548dff43"},
				UseKeyRecoverable:                true,
				KeyRecoverable:                   true,
				KeyRecoverableRequired:           true,
				ProviderId:                       "x509",
				ProviderConfig: makeAny(t, &x509ca.EndEntityProfileConfig{
					SubjectDnAttributes: []*x509ca.EndEntityProfileSubjectDNAttribute{{
						AttributeType:  x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
						AttributeValue: "Seeding EE profile CN",
						Modifiable:     true,
					}},
				}),
			},
			{
				Id:                               "9139d7c2-fcbc-49f7-b488-c1280b59392d",
				Description:                      "Generated with script",
				Name:                             "SubCA EE Profile",
				CreatedAt:                        parseTime(t, "2026-06-05T17:30:27.003427Z"),
				UpdatedAt:                        parseTime(t, "2026-06-05T17:30:27.003427Z"),
				UseEmail:                         true,
				EmailDomain:                      "no.com",
				AllowedRequests:                  1,
				DefaultCertificateAuthorityId:    new("a13a22b5-7fdb-4a06-a113-f60395a4ddc8"),
				DefaultCertificateProfileId:      new("bccda9df-ac3e-45ea-adf6-a2a3c0dd10c7"),
				AvailableCertificateAuthorityIds: []string{"a13a22b5-7fdb-4a06-a113-f60395a4ddc8"},
				AvailableCertificateProfileIds:   []string{"bccda9df-ac3e-45ea-adf6-a2a3c0dd10c7"},
				ProviderId:                       "x509",
				ProviderConfig: makeAny(t, &x509ca.EndEntityProfileConfig{
					SubjectDnAttributes: []*x509ca.EndEntityProfileSubjectDNAttribute{{
						AttributeType:  x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
						AttributeValue: "subca ee CN",
						Modifiable:     true,
					}},
				}),
			},
			{
				Id:                               "ef9ad301-ad12-477c-a8a7-f6519ae76695",
				Description:                      "Generated with script",
				Name:                             "AcmeProfileAlias",
				CreatedAt:                        parseTime(t, "2026-06-05T17:30:27.368207Z"),
				UpdatedAt:                        parseTime(t, "2026-06-05T17:30:27.368207Z"),
				UseEmail:                         true,
				EmailDomain:                      "no.com",
				AllowedRequests:                  1,
				DefaultCertificateAuthorityId:    new("a13a22b5-7fdb-4a06-a113-f60395a4ddc8"),
				DefaultCertificateProfileId:      new("c70d9093-59a8-4d85-899f-6e47a5a59f13"),
				AvailableCertificateAuthorityIds: []string{"a13a22b5-7fdb-4a06-a113-f60395a4ddc8"},
				AvailableCertificateProfileIds:   []string{"c70d9093-59a8-4d85-899f-6e47a5a59f13"},
				ProviderId:                       "x509",
				ProviderConfig: makeAny(t, &x509ca.EndEntityProfileConfig{
					SubjectDnAttributes: []*x509ca.EndEntityProfileSubjectDNAttribute{{
						AttributeType:  x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
						AttributeValue: "Acme EE profile CN",
						Modifiable:     true,
					}},
				}),
			},
		},
		KeyStorageConfigs: []*key_storage_configv1.KeyStorageConfig{
			{
				Id:                     "6188c354-8568-41de-9600-8e8dffb50e97",
				Name:                   "keystore",
				Description:            "Seeded from script",
				KeyDriverType:          "softdbkms",
				ActivationCodeToVerify: "$argon2id$v=19$m=65536,t=3,p=4$JUFTJXyO8+8hZSRpCH3h1w$NKza2Avf63Wmeq30BDAehgmccraN+wET1Eqlw5Fu6W8",
				CreatedAt:              parseTime(t, "2026-06-05T17:30:26.877582Z"),
				UpdatedAt:              parseTime(t, "2026-06-05T17:30:26.877582Z"),
			},
			{
				ActivationCodeToVerify: "$argon2id$v=19$m=65536,t=3,p=4$OtjsbJ/omC02tew8Hop0yg$EDoxFCN57jAluE0fxITeIIILRaNNxn+ZPSN8CP/U2DY",
				ConfigData: makeAny(t, &key_driverv1.KeyStorageCryptoConfig{
					WrappedDek: decodeB64(t, "HqihXOY4hoju8spnt2uP8n/W4fu7KfpZWlicqqxdVUPj9vCpLEbPLTQL8wGp48NcNY3/u7+Z9yEUhMn5up6dSc1e0VSw0yPzrc9OBG9iOC0uRIXdzGuMJnSBib3RF7H4bKGUVsOeUGkZxRqGomx0KFLJLqFJt24ord9nx56oXwgCIbCBvFcuW4+VCJS/XA+xXmaFedZO0CTg9AHHwhUkPCvD9LIBhJLgIxXVdparhIgH+VSiugy1AqCers6xziqG9l4IT+ZaQwfXMCMlrv4PtHTtXPvRu+/PD7mFVp+IfSWRlHhAorDFuUFyZKzezIsf3xiNKStbHU24COCKuGESmw=="),
				}),
				CreatedAt:        parseTime(t, "2026-07-23T19:25:14.425014Z"),
				CryptoKeyId:      new("c516b312-99df-4ef6-8076-e0bce16325d8"),
				EnableActivation: true,
				Id:               "021e1f09-1207-466e-9f33-8e7974803964",
				KeyDriverType:    "softdbkms",
				Name:             "CryptoKeyUser",
				UpdatedAt:        parseTime(t, "2026-07-23T19:25:14.425014Z"),
			},
			{
				ActivationCodeToVerify: "$argon2id$v=19$m=65536,t=3,p=4$rj6yKdKd6AG9gbSygzqHSw$uSz3eGGx+oCCiuqR7BG/tVhvC5JHCSAwDK9lfO+m50s",
				CreatedAt:              parseTime(t, "2026-07-23T19:25:14.425014Z"),
				Id:                     "62c424be-761b-466a-ad84-d200a8a02512",
				KeyDriverType:          "softdbkms",
				Name:                   "CryptoKeyHolder",
				UpdatedAt:              parseTime(t, "2026-07-23T19:25:14.425014Z"),
			},
		},
		Keys: []*keyv1.Key{
			{
				CreatedAt: parseTime(t, "2026-07-23T19:25:14.425014Z"),
				UpdatedAt: parseTime(t, "2026-07-23T19:25:14.425014Z"),
				Id:        "c516b312-99df-4ef6-8076-e0bce16325d8",
				KeyConfigData: makeAny(t, &softdbkmsv1.SoftDBKMSKeyInfo{
					KeyDataBytes: decodeB64(t, "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JSUV2QUlCQURBTkJna3Foa2lHOXcwQkFRRUZBQVNDQktZd2dnU2lBZ0VBQW9JQkFRQ3VWcmdmOWVJY0tjck8KMnQ3Y09tck1vc0s3bmQwbW9zdWNqTU1LcFRVUFdBNVdCbkF1NTlLc0lZTVJKbWh1MnNRUjhmU1dnVmw4QXpuRgpNK2V2QS9mZ0VPR01xelBIcE9ZL2tCOUN1NURZUk94cDVVVXVCM3ZyOUIybklwaElvSTk2ek9RWXQ4N0VBN042CnRmakg4cU1xWEJkODdETzNIOVBvN1I2SHRDVUF2cGJlMVNUYUFvd1d4UzVUbHBoNVZpMSsvK1ArMStFbzQwcVcKY3lVRnUwUFF2eHBZMjNpWUVpc093SFcyTzRibjNlZTlrZ2pYYzdRcFRXYXJ6dlBIVUExVEZROWdMVGZKSHcydwowT0QzRkRKOElpd0FMTkRCMzh4Y1NNS1VDVzRqaE1zUTFuNnFtOXh5c3NCanBMVHM3Z3IzNmtPZ0dxR3RMR2wvCk9nTi9FeWtYQWdNQkFBRUNnZ0VBQnQ5QU9YSkxJV3BtKzM4V2ZkUGRBSWdCNlJJRjlQbnNlMnFlWFpNTzQ3WHkKNEEwM2xZRy9MNE1sVkNNUmNYS0tKckx2a3p5SFljNE1GRUZCaHJLVXJoa1JsYWFYVDBLcGJpUCtOM2FHbjhweQpaSkkzQnpqSzk3Z1RCZExsUnllZEZaZ2NxRTl4TDdvb1NhbFdwSHNQVjNkekxaSVorbTZmYWNwcHJsWmtNYTFBCjdzQ2hCL2VZb3JuVTF0VjkxdGQ2b05XWGhLYzQxbC96S0h4T283OWpMc2pRa1NSR1FIbzhDbDJaMDJjNU0rYisKRnNkUGNhZHk4Kzd5RDNBUThKclpaZUZ2QVg3dzN4aHBlekhxaGhaUis3TlpBWWc3RGlRdUpBc0xnZVBEUDR6dwpNeStyRllwbTV4Mk9jODBINmlQMG0wb3U2dEw2T1VSaUw5N3pQYVV1SVFLQmdRRFNBbExZMXQyeVVQVVU4YWVpClIvQkVaQUNqZk5CVVNlZ0FGc0dSMHdlM25EL3RvaU9YZmd1eHlWelBSRzVXVmtLVFp6NE9zRGgwU3l0RWhWMnAKRklacFN4T215UmtHU0VZOGlqd1Z2Q01VeVE1c2VPd0xVMUtGOEVQdW9BWFZQWDZ0Q1gzK2hBcU0ydDFVVHJIZgpSSGROMkZZTWkvWmlLdnNJaU1NUEtyZ0tPUUtCZ1FEVWhKN2J0YWQzYjlFUk1OQ1NSVGdNV2xURlJmZzFMV05qCmoyZG51T0F1WUYwbVQwOWIrU1NkSnBLYVl5blJkTmx1VXNFSEVvZmo1cXBzMU1ZMm5VV0M3VHVuMnBvaXhHK1YKekRMWkdueVNQRG94bWNLNlhMbGcwMXUvVUlLNWlWRWdFSG5GTTAyTkE4MjhTQ0k3SmpLTlhoQlVjWkUzZlpNQwptTy9POGE0Tnp3S0JnSGEySllxNWVyeHZrdnB4MTZhZUw2MFpNbHM0RkxOd3k1b3hRdDVoZ2YxQ2I4aXVYSnduCi9naFRvUWp3ejhZeUlKUWVTakFYWVBJc0E1dEtJRFdSaXFFK2RTOVVnYmJSYUJLVXVYNDN5VVRZbWpTcTdoTkEKMkdjcDk5eU56SDVMc3EyeHJlMFBTcjl3Z0toRmk3cC9nMGtYdnh4OGladllXK3JwRkFvZ3hjUFJBb0dBWjB2NwpKMUlaajExallwYTJtcEpZbHZDRlNjb2p4ajFFbFEwTU53ZE91RndRaXVGNzhubWNTV0tKV2MrZmNQYjZCTHptCnBEaG1vdWpvcDdPWWtNMUxEME9lZm8wcjVJQlV1SndqanhGbndYRFMzRzhmanBRcGF4M3c5NEg3dUpFOVJIZWQKcUxPeUd6dmhFWWFDVlB2UkVKUExIakNCWkZaK1VZSGk5bFRVeEZNQ2dZQXVXQlFxWGZ2K2tpcGV2bG1id0dvMApkbkovR280aUJjdy9qa1RyWElPUDdHcVNGWEQ4YnE1RzllV3lWYlppMFlaTE9VVjhWcHNoejBCRlM3MzNKQ2U4CkZhRlBNSkQwQlRqVnVjWnY2SVE0Snd4VTlMMTlPNVJhZ21kMFVoUUdmUndvVTVXNFFBenRXUlZHMU5Xc1grU0cKYlY3SFFCV0MzSVkwWTJ6NXIydXFDQT09Ci0tLS0tRU5EIFBSSVZBVEUgS0VZLS0tLS0K"),
				}),
				KeyDriverType:      "softdbkms",
				KeyStorageConfigId: "62c424be-761b-466a-ad84-d200a8a02512",
				KeyType:            keyv1.KeyType_KEY_TYPE_RSA_2048,
				Name:               "CryptoKey",
				PublicKeyHash:      "ffcee305ade785606c253e39f591d8df3b8965cd",
				PublicKeyPem:       "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArla4H/XiHCnKztre3Dpq\nzKLCu53dJqLLnIzDCqU1D1gOVgZwLufSrCGDESZobtrEEfH0loFZfAM5xTPnrwP3\n4BDhjKszx6TmP5AfQruQ2ETsaeVFLgd76/QdpyKYSKCPeszkGLfOxAOzerX4x/Kj\nKlwXfOwztx/T6O0eh7QlAL6W3tUk2gKMFsUuU5aYeVYtfv/j/tfhKONKlnMlBbtD\n0L8aWNt4mBIrDsB1tjuG593nvZII13O0KU1mq87zx1ANUxUPYC03yR8NsNDg9xQy\nfCIsACzQwd/MXEjClAluI4TLENZ+qpvccrLAY6S07O4K9+pDoBqhrSxpfzoDfxMp\nFwIDAQAB\n-----END PUBLIC KEY-----\n",
			},
			{
				Id:                 "5717455a-5852-4b97-b611-33407476187a",
				Name:               "ECDSA-root-key",
				Description:        "Seeded",
				CreatedAt:          parseTime(t, "2026-06-05T17:30:26.900648Z"),
				UpdatedAt:          parseTime(t, "2026-06-05T17:30:26.900648Z"),
				KeyType:            keyv1.KeyType_KEY_TYPE_ECDSA_P256,
				KeyDriverType:      "softdbkms",
				KeyStorageConfigId: "6188c354-8568-41de-9600-8e8dffb50e97",
				KeyConfigData: makeAny(t, &softdbkmsv1.SoftDBKMSKeyInfo{
					KeyDataBytes: decodeB64(t, "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JR0hBZ0VBTUJNR0J5cUdTTTQ5QWdFR0NDcUdTTTQ5QXdFSEJHMHdhd0lCQVFRZzNIOVFyUnoydnRscll4c2MKcVg5d045bkFVbVU3L0ExS3E0MUdXTlpJd0thaFJBTkNBQVJiT0U4aStsYUFYSnl0a24yVWN1U0sreER0QlIrYgpleU10WmVCVmtSY3R0dlkzQmxUZXQwZ2xFRnN0eTNMNjIzTTIySXV4c0c5UVk0MFZnSGZLOWdheAotLS0tLUVORCBQUklWQVRFIEtFWS0tLS0tCg=="),
				}),
				PublicKeyPem:  "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWzhPIvpWgFycrZJ9lHLkivsQ7QUf\nm3sjLWXgVZEXLbb2NwZU3rdIJRBbLcty+ttzNtiLsbBvUGONFYB3yvYGsQ==\n-----END PUBLIC KEY-----\n",
				PublicKeyHash: "89eee15fdcd1f35b29e95df6ed5d71a232d3abc4",
			},
			{
				Id:                 "b4633875-1ea7-4123-b016-99e28acdbcc3",
				Name:               "ECDSA-subCA",
				Description:        "Seeded",
				CreatedAt:          parseTime(t, "2026-06-05T17:30:26.963396Z"),
				UpdatedAt:          parseTime(t, "2026-06-05T17:30:26.963396Z"),
				KeyType:            keyv1.KeyType_KEY_TYPE_ECDSA_P256,
				KeyDriverType:      "softdbkms",
				KeyStorageConfigId: "6188c354-8568-41de-9600-8e8dffb50e97",
				KeyConfigData: makeAny(t, &softdbkmsv1.SoftDBKMSKeyInfo{
					KeyDataBytes: decodeB64(t, "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JR0hBZ0VBTUJNR0J5cUdTTTQ5QWdFR0NDcUdTTTQ5QXdFSEJHMHdhd0lCQVFRZ3U2OW56RHhMMlF1dGZCUFoKZlBKUVE5YktHOEtNTjM1RUNzS01tTXQwQU8yaFJBTkNBQVQ5azhXeXhvSmh5RW1jOURybCsrMEtxbG5LOFVuZwp0Y21NeWt3RWtaQU5GUjBCTlVHRDJzcjJUWjdkMDBtTzRJQllDN1Y3MSsyZyszNjBDOVBuY1E4TAotLS0tLUVORCBQUklWQVRFIEtFWS0tLS0tCg=="),
				}),
				PublicKeyPem:  "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE/ZPFssaCYchJnPQ65fvtCqpZyvFJ\n4LXJjMpMBJGQDRUdATVBg9rK9k2e3dNJjuCAWAu1e9ftoPt+tAvT53EPCw==\n-----END PUBLIC KEY-----\n",
				PublicKeyHash: "081b9c19571bfa6d8b0b2e5ff27664ec839ac4f9",
			},
		},
		Roles: []*authv1.Role{{
			Id:        "fd636d18-38f6-4b92-9b2c-5c964d737eb7",
			Name:      "Approver Role",
			CreatedAt: parseTime(t, "2026-06-05T17:30:26.796917Z"),
			UpdatedAt: parseTime(t, "2026-06-05T17:30:26.796917Z"),
		}},
	}
}

func assertExportDataCounts(t *testing.T, out, data *importerv1.ExportData) {
	t.Helper()
	assert.Equal(t, len(out.ApprovalProfiles), len(data.ApprovalProfiles))
	assert.Equal(t, len(out.CertificateAuthorities), len(data.CertificateAuthorities))
	assert.Equal(t, len(out.CertificateProfiles), len(data.CertificateProfiles))
	assert.Equal(t, len(out.Certificates), len(data.Certificates))
	assert.Equal(t, len(out.Publishers), len(data.Publishers))
	assert.Equal(t, len(out.CustomCertificateExtensions), len(data.CustomCertificateExtensions))
	assert.Equal(t, len(out.CustomEkus), len(data.CustomEkus))
	assert.Equal(t, len(out.EndEntities), len(data.EndEntities))
	assert.Equal(t, len(out.EndEntityProfiles), len(data.EndEntityProfiles))
	// The test client's certificate issuer contributes one storage config and key.
	assert.Len(t, out.KeyStorageConfigs, len(data.KeyStorageConfigs)+1)
	assert.Len(t, out.Keys, len(data.Keys)+1)
	// system roles (superadmin, service principal roles) are excluded from
	// export, so only the imported roles appear
	assert.Equal(t, len(out.Roles), len(data.Roles))
	assert.Equal(t, len(out.EnrollmentRequests), len(data.EnrollmentRequests))
}

// expectedImportModelCounts maps each importer's reported model name to the
// number of records in data. The role importer folds permission counts into
// its "roles" result.
func expectedImportModelCounts(data *importerv1.ExportData) map[string]int64 {
	return map[string]int64{
		"approval_profiles":             int64(len(data.ApprovalProfiles)),
		"certificate_authorities":       int64(len(data.CertificateAuthorities)),
		"certificate_profiles":          int64(len(data.CertificateProfiles)),
		"certificates":                  int64(len(data.Certificates)),
		"custom_certificate_extensions": int64(len(data.CustomCertificateExtensions)),
		"custom_ekus":                   int64(len(data.CustomEkus)),
		"end_entities":                  int64(len(data.EndEntities)),
		"end_entity_profiles":           int64(len(data.EndEntityProfiles)),
		"enrollment_requests":           int64(len(data.EnrollmentRequests)),
		"key_storage_configs":           int64(len(data.KeyStorageConfigs)),
		"keys":                          int64(len(data.Keys)),
		"publishers":                    int64(len(data.Publishers)),
		"roles":                         int64(len(data.Roles) + len(data.Permissions)),
	}
}

// assertImportResultCounts checks that result reports every populated model
// with the expected record count, either as inserted (fresh import) or skipped
// (conflict-strategy SKIP re-import), and no replaced/deleted rows.
func assertImportResultCounts(t *testing.T, result *importerv1.ImportResult, data *importerv1.ExportData, inserted bool) {
	t.Helper()
	models := make(map[string]*importerv1.ModelImportResult, len(result.GetModels()))
	for _, m := range result.GetModels() {
		models[m.GetModel()] = m
	}
	for model, count := range expectedImportModelCounts(data) {
		if count == 0 {
			continue
		}
		m := models[model]
		require.NotNil(t, m, "missing import result for model %q", model)
		if inserted {
			assert.Equal(t, count, m.GetInserted(), "model %q inserted", model)
			assert.Zero(t, m.GetSkipped(), "model %q skipped", model)
		} else {
			assert.Equal(t, count, m.GetSkipped(), "model %q skipped", model)
			assert.Zero(t, m.GetInserted(), "model %q inserted", model)
		}
		assert.Zero(t, m.GetReplaced(), "model %q replaced", model)
		assert.Zero(t, m.GetDeleted(), "model %q deleted", model)
	}
}

func splitExportDataForStream(t *testing.T, data *importerv1.ExportData) (*importerv1.ExportData, *importerv1.ExportData) {
	t.Helper()
	raw, err := proto.Marshal(data)
	require.NoError(t, err)

	first := &importerv1.ExportData{}
	require.NoError(t, proto.Unmarshal(raw, first))
	second := &importerv1.ExportData{}

	msg := first.ProtoReflect()
	fields := msg.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		field := fields.Get(i)
		if !field.IsList() {
			continue
		}

		list := msg.Mutable(field).List()
		if list.Len() < 2 {
			continue
		}

		secondList := second.ProtoReflect().Mutable(field).List()
		for list.Len() > 1 {
			last := list.Get(list.Len() - 1)
			secondList.Append(last)
			list.Truncate(list.Len() - 1)
		}
	}

	return first, second
}
