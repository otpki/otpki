package auth

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

var (
	userPrincipalMarshalOpts = protojson.MarshalOptions{
		UseProtoNames:     true,
		EmitDefaultValues: true,
		UseEnumNumbers:    true,
	}

	userPrincipalUnmarshalOpts = protojson.UnmarshalOptions{
		DiscardUnknown: true,
	}

	rawNull = json.RawMessage("null")
	rawObj  = json.RawMessage(`{}`)
)

type userPrincipalAuthzView struct {
	ProviderID   uuid.UUID     `json:"provider_id,omitzero"`
	OIDCIdentity *OIDCIdentity `json:"oidc_identity,omitempty"`

	User        json.RawMessage              `json:"user"`
	Groups      []json.RawMessage            `json:"groups"`
	Roles       []json.RawMessage            `json:"roles"`
	Permissions map[string][]json.RawMessage `json:"permissions"`
}

func (u UserPrincipal) MarshalJSON() ([]byte, error) {
	view, err := u.toAuthzView(userPrincipalMarshalOpts)
	if err != nil {
		return nil, err
	}
	return json.Marshal(view)
}

func (u UserPrincipal) toAuthzView(opts protojson.MarshalOptions) (*userPrincipalAuthzView, error) {
	view := &userPrincipalAuthzView{
		OIDCIdentity: u.OIDCIdentity,
		User:         rawObj, // keep a stable object shape
		Groups:       make([]json.RawMessage, len(u.Groups)),
		Roles:        make([]json.RawMessage, len(u.Roles)),
		Permissions:  make(map[string][]json.RawMessage, len(u.Permissions)),
	}

	if u.OIDCIdentity != nil {
		view.ProviderID = u.OIDCIdentity.ProviderID
	}
	// user
	if u.User != nil {
		b, err := marshalProtoRaw(opts, u.User)
		if err != nil {
			return nil, err
		}
		view.User = b
	}

	// groups
	view.Groups = make([]json.RawMessage, len(u.Groups))
	if err := marshalProtoPtrSliceInto(view.Groups, opts, u.Groups); err != nil {
		return nil, err
	}

	// roles
	view.Roles = make([]json.RawMessage, len(u.Roles))
	if err := marshalProtoPtrSliceInto(view.Roles, opts, u.Roles); err != nil {
		return nil, err
	}

	// permissions
	for roleID, perms := range u.Permissions {
		arr := make([]json.RawMessage, len(perms))
		if err := marshalProtoPtrSliceInto(arr, opts, perms); err != nil {
			return nil, err
		}
		if err := normalizePermissionObjectIDs(arr); err != nil {
			return nil, err
		}
		view.Permissions[roleID.String()] = arr
	}

	return view, nil
}

func (u *UserPrincipal) UnmarshalJSON(data []byte) error {
	var view userPrincipalAuthzView
	if err := json.Unmarshal(data, &view); err != nil {
		return err
	}

	u.OIDCIdentity = view.OIDCIdentity
	if u.OIDCIdentity != nil {
		u.OIDCIdentity.ProviderID = view.ProviderID
	}

	// user
	if len(view.User) == 0 || isEmptyObject(view.User) || isNullRaw(view.User) {
		u.User = nil
	} else {
		u.User = &authPB.User{}
		if err := unmarshalProtoRaw(userPrincipalUnmarshalOpts, view.User, u.User); err != nil {
			return fmt.Errorf("unmarshal user: %w", err)
		}
	}

	// groups
	gs, err := unmarshalProtoPtrSlice[authPB.Group, *authPB.Group](userPrincipalUnmarshalOpts, view.Groups)
	if err != nil {
		return err
	}
	u.Groups = gs

	// roles
	rs, err := unmarshalProtoPtrSlice[authPB.Role, *authPB.Role](
		userPrincipalUnmarshalOpts,
		view.Roles,
	)
	if err != nil {
		return err
	}
	u.Roles = rs

	// permissions
	if len(view.Permissions) == 0 {
		u.Permissions = nil
	} else {
		u.Permissions = make(map[uuid.UUID][]*authPB.Permission, len(view.Permissions))
		for roleKey, raws := range view.Permissions {
			roleID, err := uuid.Parse(roleKey)
			if err != nil {
				return fmt.Errorf("unmarshal permissions: invalid role id %q: %w", roleKey, err)
			}

			ps, err := unmarshalProtoPtrSlice[authPB.Permission, *authPB.Permission](
				userPrincipalUnmarshalOpts,
				raws,
			)
			if err != nil {
				return fmt.Errorf("unmarshal permission[%s]: %w", roleKey, err)
			}
			u.Permissions[roleID] = ps
		}
	}

	return nil
}

func marshalProtoRaw(opts protojson.MarshalOptions, m proto.Message) (json.RawMessage, error) {
	// NOTE: opts.Marshal already allocates we just return the bytes as RawMessage.
	b, err := opts.Marshal(m)
	if err != nil {
		return nil, err
	}
	return b, nil
}

type protoPtr[S any] interface {
	~*S
	proto.Message
}

func marshalProtoPtrSliceInto[S any, P protoPtr[S]](
	dst []json.RawMessage,
	opts protojson.MarshalOptions,
	src []P,
) error {
	// dst must be len(src)
	for i, m := range src {
		if m == nil {
			dst[i] = rawNull
			continue
		}
		b, err := opts.Marshal(m)
		if err != nil {
			return err
		}
		dst[i] = json.RawMessage(b)
	}
	return nil
}

func unmarshalProtoPtrSlice[S any, P protoPtr[S]](
	opts protojson.UnmarshalOptions,
	raws []json.RawMessage,
) ([]P, error) {
	if len(raws) == 0 {
		return nil, nil
	}
	out := make([]P, len(raws))
	for i, raw := range raws {
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 || bytes.Equal(raw, rawNull) {
			continue // preserve nil entry
		}
		m := P(new(S))
		if err := opts.Unmarshal(raw, m); err != nil {
			return nil, fmt.Errorf("unmarshal[%d]: %w", i, err)
		}
		out[i] = m
	}
	return out, nil
}

func unmarshalProtoRaw(opts protojson.UnmarshalOptions, raw json.RawMessage, dst proto.Message) error {
	// trim to tolerate whitespace.
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, rawNull) {
		return nil
	}
	return opts.Unmarshal(raw, dst)
}

func isNullRaw(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), rawNull)
}

func isEmptyObject(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), rawObj)
}

func normalizePermissionObjectIDs(raws []json.RawMessage) error {
	for i, raw := range raws {
		if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), rawNull) {
			continue
		}
		normalized, err := normalizeNullableUUIDField(raw, "object_id")
		if err != nil {
			return fmt.Errorf("normalize permission[%d]: %w", i, err)
		}
		raws[i] = normalized
	}
	return nil
}

func normalizeNullableUUIDField(raw json.RawMessage, field string) (json.RawMessage, error) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}

	if _, ok := obj[field]; ok {
		return raw, nil
	}

	obj[field] = nil
	b, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}
