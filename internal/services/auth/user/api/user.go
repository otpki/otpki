package api

import (
	"context"
	"maps"
	"slices"

	"connectrpc.com/connect/v2"
	userPB "github.com/otpki/otpki/gen/otpki/public/auth/user/v1"
	"github.com/otpki/otpki/internal/services/auth/user"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type ServiceHandler struct {
	*ServiceHandlerLimited
}

func NewServiceHandler(userStore user.Store) *ServiceHandler {
	return &ServiceHandler{ServiceHandlerLimited: NewServiceHandlerLimited(userStore)}
}

func (s *ServiceHandler) CreateUser(ctx context.Context, req *userPB.CreateUserRequest) (*userPB.CreateUserResponse, error) {
	u := req.User
	// CreateUser only pre-provisions the local authorization record; read-only
	// identity/system fields are rejected so callers cannot squat on an OIDC
	// identity binding — the authenticator links sub/iss at first login.
	if u.GetId() != "" || u.GetIsSystemUser() || u.GetOidcIssuer() != "" || u.GetOidcSubject() != "" ||
		u.GetCreatedAt() != nil || u.GetUpdatedAt() != nil {
		return nil, connect.Errorf(connect.CodeInvalidArgument,
			"id, is_system_user, oidc_issuer, oidc_subject, created_at, and updated_at are read-only")
	}
	// roles come exclusively from OIDC claim sync at login; a manually assigned
	// set would be overwritten on the user's next login.
	if len(u.GetRoles()) > 0 {
		return nil, connect.Errorf(connect.CodeInvalidArgument,
			"roles are assigned by OIDC claim sync and cannot be set manually")
	}
	id, err := s.userStore.CreateUser(ctx, u)
	if err != nil {
		return nil, err
	}
	return &userPB.CreateUserResponse{Id: id.String()}, nil
}

func (s *ServiceHandler) GetUser(ctx context.Context, req *userPB.GetUserRequest) (*userPB.GetUserResponse, error) {
	data, err := s.userStore.GetUser(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &userPB.GetUserResponse{User: data}, nil
}

func (s *ServiceHandler) GetUserByUsername(ctx context.Context, req *userPB.GetUserByUsernameRequest) (*userPB.GetUserByUsernameResponse, error) {
	data, err := s.userStore.GetUserByUsername(ctx, req.Username)
	if err != nil {
		return nil, err
	}
	return &userPB.GetUserByUsernameResponse{User: data}, nil
}

// writableUserUpdatePaths are the User fields callers may modify through the
// public UpdateUser RPC. OIDC identity fields (oidc_subject, oidc_issuer) are
// excluded: they bind the user to an external identity and are set only by the
// authenticator during claim sync/pre-provisioned linking. roles are likewise
// excluded because claim sync replaces the set on every login. is_system_user
// and audit fields are read-only.
var writableUserUpdatePaths = map[string]struct{}{
	"username":    {},
	"first_name":  {},
	"last_name":   {},
	"email":       {},
	"description": {},
	"disabled":    {},
	"groups":      {},
}

func (s *ServiceHandler) UpdateUser(ctx context.Context, req *userPB.UpdateUserRequest) (*userPB.UpdateUserResponse, error) {
	mask := req.UpdateMask
	if mask == nil || len(mask.Paths) == 0 {
		// no mask = update all writable fields (identity binding fields are
		// never writable through this endpoint)
		mask = &fieldmaskpb.FieldMask{Paths: slices.Collect(maps.Keys(writableUserUpdatePaths))}
	} else {
		for _, path := range mask.Paths {
			if _, ok := writableUserUpdatePaths[path]; !ok {
				return nil, connect.Errorf(connect.CodeInvalidArgument, "field %q is not writable via UpdateUser", path)
			}
		}
	}
	if err := s.userStore.UpdateUser(ctx, req.User, mask); err != nil {
		return nil, err
	}
	return &userPB.UpdateUserResponse{}, nil
}

func (s *ServiceHandler) DeleteUser(ctx context.Context, req *userPB.DeleteUserRequest) (*userPB.DeleteUserResponse, error) {
	if err := s.userStore.DeleteUser(ctx, req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &userPB.DeleteUserResponse{}, nil
}

func (s *ServiceHandler) GetUserList(ctx context.Context, req *userPB.GetUserListRequest) (*userPB.GetUserListResponse, error) {
	data, meta, err := s.userStore.GetUserList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	return &userPB.GetUserListResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}

func (s *ServiceHandler) CheckCurrentUserPermission(ctx context.Context, req *userPB.CheckCurrentUserPermissionRequest) (*userPB.CheckCurrentUserPermissionResponse, error) {
	allowed, err := s.userStore.CheckCurrentUserPermission(ctx, req.ResourceType, req.ActionType)
	if err != nil {
		return nil, err
	}
	return &userPB.CheckCurrentUserPermissionResponse{
		Allowed: allowed,
	}, nil
}
