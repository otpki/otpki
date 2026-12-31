package local

import (
	"context"
	"testing"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certificateProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/internal/services/enrollment/enroller"
	"github.com/otpki/otpki/internal/services/enrollment/enrollmentrequest"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/internal/services/issuance/endentity"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile"
	"github.com/otpki/otpki/pkg/config"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// recordingEEStore is an endentity.Store fake that records the username of the
// principal attached to each call's context, so tests can assert the original
// user identity survives the enrollment permission override.
type recordingEEStore struct {
	endentity.Store
	created   *eePB.EndEntity
	usernames []string
}

func (f *recordingEEStore) record(ctx context.Context) {
	if p, ok := authsdk.UserPrincipalFromContext(ctx); ok && p.User != nil {
		f.usernames = append(f.usernames, p.User.GetUsername())
	}
}

func (f *recordingEEStore) GetEndEntity(ctx context.Context, id uuid.UUID) (*eePB.EndEntity, error) {
	f.record(ctx)
	if f.created != nil && f.created.GetIdUUID() == id {
		return f.created, nil
	}
	return nil, endentity.ErrEndEntityNotFound.New(ctx, "end entity not found")
}

func (f *recordingEEStore) GetEndEntityByLoginID(ctx context.Context, loginID string) (*eePB.EndEntity, error) {
	f.record(ctx)
	if f.created != nil && f.created.GetLoginId() == loginID {
		return f.created, nil
	}
	return nil, endentity.ErrEndEntityNotFound.New(ctx, "end entity not found")
}

func (f *recordingEEStore) CreateEndEntity(ctx context.Context, ee *eePB.EndEntity) (uuid.UUID, error) {
	f.record(ctx)
	stored := proto.CloneOf(ee)
	if stored.Id == "" {
		stored.Id = uuid.Must(uuid.NewV7()).String()
	}
	f.created = stored
	return stored.GetIdUUID(), nil
}

func (f *recordingEEStore) UpdateEndEntity(ctx context.Context, ee *eePB.EndEntity, _ *fieldmaskpb.FieldMask) error {
	f.record(ctx)
	f.created = proto.CloneOf(ee)
	return nil
}

type (
	unusedCAService              struct{ certificateauthority.Service }
	unusedWorkItemStore          struct{ workitem.Store }
	unusedCertStore              struct{ certificate.Store }
	unusedEnrollmentRequestStore struct{ enrollmentrequest.Store }
)

var testAuthConfig = config.Config{Auth: config.AuthConfig{Enabled: true}}

func enrollOnlyContext(t *testing.T) context.Context {
	t.Helper()
	roleID := uuid.Must(uuid.NewV7())
	principal := &authsdk.UserPrincipal{
		User: &authPB.User{
			Id:        uuid.Must(uuid.NewV7()).String(),
			Username:  "enrollonly",
			FirstName: "Enroll",
			LastName:  "Only",
		},
		Roles: []*authPB.Role{{Id: roleID.String(), Name: "enroll-only"}},
		Permissions: map[uuid.UUID][]*authPB.Permission{
			roleID: {{
				IsAllowed:    true,
				ResourceType: authPB.Resource_RESOURCE_END_ENTITY,
				ActionType:   authPB.Action_ACTION_ENROLL,
			}},
		},
	}
	return authsdk.WithUserPrincipal(t.Context(), principal)
}

// authorizedEnrollService wires the enrollment service through the real
// generated auth wrappers around in-memory fakes, so every internal call is
// evaluated by the actual authorization engine.
func authorizedEnrollService(eeStore *recordingEEStore) (enroller.Service, *Service) {
	conf := testAuthConfig

	eepID := uuid.Must(uuid.NewV7())
	cpID := uuid.Must(uuid.NewV7())
	caID := uuid.Must(uuid.NewV7())

	impl := &Service{
		es: endentity.WrapStore(eeStore, conf),
		cp: certificateprofile.WrapStore(&fakeCertProfileStore{profile: &certificateProfilePB.CertificateProfile{Id: cpID.String()}}, conf),
		eep: endentityprofile.WrapStore(&fakeEEProfileStore{profile: &eeProfilePB.EndEntityProfile{
			Id:                            eepID.String(),
			ProviderId:                    "x509",
			AllowedRequests:               5,
			DefaultCertificateProfileId:   new(cpID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
		}}, conf),
		cas: certificateauthority.WrapStore(&fakeCAStore{cas: map[uuid.UUID]*caPB.CertificateAuthority{
			caID: {Id: caID.String(), ProviderId: "x509"},
		}}, conf),
		ca:  &unusedCAService{},
		wi:  workitem.WrapStore(&unusedWorkItemStore{}, conf),
		cs:  certificate.WrapStore(&unusedCertStore{}, conf),
		ers: &unusedEnrollmentRequestStore{},
	}
	return enroller.WrapService(impl, conf), impl
}

func inlineAddRequest(eepID uuid.UUID) *enroller.EnrollRequest {
	return &enroller.EnrollRequest{
		Enrollment: &enrollPB.EnrollmentRequest{},
		EndEntity: &eePB.EndEntity{
			EndEntityProfileId: eepID.String(),
			LoginId:            "alice",
			Password:           "a-usable-password",
		},
	}
}

// An enroll-only principal can complete an inline add/edit enrollment even
// though it lacks every read/create permission the operation transitively
// performs. The internal permission grant is merged into the caller's own
// principal, so wrapped stores still observe the original user identity.
func TestEnrollOnlyPrincipalCanEnroll(t *testing.T) {
	eeStore := &recordingEEStore{}
	svc, _ := authorizedEnrollService(eeStore)

	// the fake profile store serves its profile for any requested ID, so the
	// inline entity may reference an arbitrary profile ID
	resp, err := svc.Enroll(enrollOnlyContext(t), inlineAddRequest(uuid.Must(uuid.NewV7())))
	require.NoError(t, err)
	require.NotNil(t, resp.GetEndEntity())
	assert.Equal(t, "alice", resp.GetEndEntity().GetLoginId())

	// the wrapped store observed the merged principal; the user identity is
	// still the enroll-only caller
	require.NotEmpty(t, eeStore.usernames)
	for _, username := range eeStore.usernames {
		assert.Equal(t, "enrollonly", username)
	}
}

// The merged grant exists only inside the enroll implementation. the same
// principal cannot perform direct end entity or certificate operations.
func TestEnrollOnlyPrincipalCannotManageEndEntitiesDirectly(t *testing.T) {
	eeStore := &recordingEEStore{}
	_, impl := authorizedEnrollService(eeStore)

	ctx := enrollOnlyContext(t)
	_, err := impl.es.CreateEndEntity(ctx, &eePB.EndEntity{LoginId: "mallory"})
	assert.ErrorIs(t, err, authsdk.ErrUnauthorized)
	err = impl.es.UpdateEndEntity(ctx, &eePB.EndEntity{Id: uuid.Must(uuid.NewV7()).String()}, nil)
	assert.ErrorIs(t, err, authsdk.ErrUnauthorized)
	_, err = impl.es.GetEndEntity(ctx, uuid.Must(uuid.NewV7()))
	assert.ErrorIs(t, err, authsdk.ErrUnauthorized)
	_, err = impl.eep.GetEndEntityProfile(ctx, uuid.Must(uuid.NewV7()))
	assert.ErrorIs(t, err, authsdk.ErrUnauthorized)
	_, err = impl.cp.GetCertificateProfile(ctx, uuid.Must(uuid.NewV7()))
	assert.ErrorIs(t, err, authsdk.ErrUnauthorized)
	_, err = impl.cas.GetCertificateAuthority(ctx, uuid.Must(uuid.NewV7()))
	assert.ErrorIs(t, err, authsdk.ErrUnauthorized)
}

// A principal without ENROLL is rejected by the service wrapper before the
// implementation runs.
func TestEnrollDeniedWithoutEnrollPermission(t *testing.T) {
	eeStore := &recordingEEStore{}
	svc, _ := authorizedEnrollService(eeStore)

	roleID := uuid.Must(uuid.NewV7())
	principal := &authsdk.UserPrincipal{
		User:  &authPB.User{Id: uuid.Must(uuid.NewV7()).String(), Username: "reader"},
		Roles: []*authPB.Role{{Id: roleID.String(), Name: "ee-reader"}},
		Permissions: map[uuid.UUID][]*authPB.Permission{
			roleID: {{
				IsAllowed:    true,
				ResourceType: authPB.Resource_RESOURCE_END_ENTITY,
				ActionType:   authPB.Action_ACTION_READ,
			}},
		},
	}
	ctx := authsdk.WithUserPrincipal(t.Context(), principal)

	_, err := svc.Enroll(ctx, inlineAddRequest(uuid.Must(uuid.NewV7())))
	assert.ErrorIs(t, err, authsdk.ErrUnauthorized)
	assert.Empty(t, eeStore.usernames, "implementation must not run when the wrapper denies")
}
