package router

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectproto"
	"connectrpc.com/vanguard"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type patchMaskKey struct{}

type patchMaskState struct{ mask *fieldmaskpb.FieldMask }

func withPatchMask(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			r = r.WithContext(context.WithValue(r.Context(), patchMaskKey{}, &patchMaskState{}))
		}
		next.ServeHTTP(w, r)
	})
}

// patchJSONCodec captures the mask of a resource-body PATCH binding. Raw JSON
// preserves fields explicitly set to zero, false, or null.
type patchJSONCodec struct{ *vanguard.JSONCodec }

func newPatchJSONCodec(resolver connectproto.TypeResolver) vanguard.RESTCodec {
	return &patchJSONCodec{JSONCodec: vanguard.NewJSONCodec(resolver)}
}

func (c *patchJSONCodec) UnmarshalRead(ctx context.Context, src io.Reader, msg any) error {
	state, _ := ctx.Value(patchMaskKey{}).(*patchMaskState)
	if state == nil {
		return c.JSONCodec.UnmarshalRead(ctx, src, msg)
	}
	data, err := io.ReadAll(src)
	if err != nil {
		return err
	}
	if err := c.JSONCodec.UnmarshalRead(ctx, bytes.NewReader(data), msg); err != nil {
		return err
	}
	resource, ok := msg.(proto.Message)
	// Bindings with body "*" carry the request envelope and its explicit mask.
	if !ok || updateMaskField(resource.ProtoReflect()) != nil {
		return nil
	}
	paths, err := patchMaskPaths(data, resource.ProtoReflect().Descriptor())
	if err != nil {
		return err
	}
	state.mask = &fieldmaskpb.FieldMask{Paths: paths}
	state.mask.Normalize()
	return nil
}

type patchMaskStream struct {
	connect.ServerStream
	state *patchMaskState
}

func (s patchMaskStream) Receive(msg any) error {
	if err := s.ServerStream.Receive(msg); err != nil {
		return err
	}
	request, ok := msg.(proto.Message)
	if !ok || s.state.mask == nil {
		return nil
	}
	reflect := request.ProtoReflect()
	field := updateMaskField(reflect)
	if field == nil {
		return nil
	}
	// URL parameters are decoded after the body. An explicit mask, including an
	// explicitly empty one, takes precedence over the body-derived mask.
	if !reflect.Has(field) {
		reflect.Set(field, protoreflect.ValueOfMessage(s.state.mask.ProtoReflect()))
	}
	mask, _ := reflect.Get(field).Message().Interface().(*fieldmaskpb.FieldMask)
	if mask == nil || len(mask.GetPaths()) == 0 {
		return connect.NewError(connect.CodeInvalidArgument, "PATCH requires a non-empty update mask")
	}
	return nil
}

func updateMaskField(msg protoreflect.Message) protoreflect.FieldDescriptor {
	field := msg.Descriptor().Fields().ByName("update_mask")
	if field == nil || field.IsList() || field.Message() == nil || field.Message().FullName() != "google.protobuf.FieldMask" {
		return nil
	}
	return field
}

func patchMaskPaths(data []byte, descriptor protoreflect.MessageDescriptor) ([]string, error) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return nil, err
	}
	var paths []string
	for key, value := range object {
		field := descriptor.Fields().ByJSONName(key)
		if field == nil {
			field = descriptor.Fields().ByName(protoreflect.Name(key))
		}
		if field == nil {
			continue // Match Vanguard's default of discarding unknown JSON fields.
		}
		path := string(field.Name())
		value = bytes.TrimSpace(value)
		if !field.IsList() && !field.IsMap() && field.Message() != nil && !customJSONMessage(field.Message()) && len(value) > 0 && value[0] == '{' {
			children, err := patchMaskPaths(value, field.Message())
			if err != nil {
				return nil, err
			}
			var object map[string]json.RawMessage
			if err := json.Unmarshal(value, &object); err != nil {
				return nil, err
			}
			if len(object) > 0 {
				for _, child := range children {
					paths = append(paths, path+"."+child)
				}
				continue
			}
		}
		paths = append(paths, path)
	}
	return paths, nil
}

// These messages use JSON representations whose keys are not protobuf fields.
func customJSONMessage(descriptor protoreflect.MessageDescriptor) bool {
	switch descriptor.FullName() {
	case "google.protobuf.Any", "google.protobuf.Timestamp", "google.protobuf.Duration", "google.protobuf.FieldMask",
		"google.protobuf.Struct", "google.protobuf.Value", "google.protobuf.ListValue",
		"google.protobuf.DoubleValue", "google.protobuf.FloatValue", "google.protobuf.Int64Value", "google.protobuf.UInt64Value",
		"google.protobuf.Int32Value", "google.protobuf.UInt32Value", "google.protobuf.BoolValue", "google.protobuf.StringValue", "google.protobuf.BytesValue":
		return true
	default:
		return false
	}
}
