package interceptors

import (
	"context"
	"strconv"
	"sync/atomic"

	"connectrpc.com/connect/v2"
	openapi_v3 "github.com/google/gnostic-models/openapiv3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

type readOnlyCtxKey struct{}

// The handler's context is created before Receive. Publish each received
// message's violations atomically so concurrent send-side work can read them.
type readOnlyState struct {
	violations atomic.Pointer[ReadOnlyViolations]
}

type ReadOnlyViolation struct {
	FieldName string
	Path      string
}

type ReadOnlyViolations []ReadOnlyViolation

func GetReadOnlyViolations(ctx context.Context) ReadOnlyViolations {
	if state, ok := ctx.Value(readOnlyCtxKey{}).(*readOnlyState); ok {
		if v := state.violations.Load(); v != nil {
			return *v
		}
		return nil
	}
	if v := ctx.Value(readOnlyCtxKey{}); v != nil {
		if violations, ok := v.(ReadOnlyViolations); ok {
			return violations
		}
	}
	return nil
}

func ReadOnlyFieldInterceptor() connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			var state readOnlyState
			ctx = context.WithValue(ctx, readOnlyCtxKey{}, &state)
			return next(ctx, spec, serverStream{
				ServerStream: stream,
				receive: func(msg any) error {
					if err := stream.Receive(msg); err != nil {
						return err
					}
					violations := findReadOnlyViolations(msg)
					state.violations.Store(&violations)
					return nil
				},
			})
		}
	}
}

func findReadOnlyViolations(msg any) ReadOnlyViolations {
	if msg == nil {
		return nil
	}

	m, ok := msg.(proto.Message)
	if !ok {
		return nil
	}

	var violations ReadOnlyViolations
	checkReadOnlyFieldsSet(m.ProtoReflect(), "", &violations)
	return violations
}

func checkReadOnlyFieldsSet(msg protoreflect.Message, path string, violations *ReadOnlyViolations) {
	fields := msg.Descriptor().Fields()

	for i := 0; i < fields.Len(); i++ {
		field := fields.Get(i)
		fieldName := string(field.Name())
		fieldPath := path
		if fieldPath == "" {
			fieldPath = fieldName
		} else {
			fieldPath = fieldPath + "." + fieldName
		}

		// if the field is set and it is read-only
		if msg.Has(field) && isReadOnly(field) {
			// add to violations
			*violations = append(*violations, ReadOnlyViolation{
				FieldName: string(field.FullName()),
				Path:      fieldPath,
			})
		}

		// recursively check message fields
		if field.Kind() == protoreflect.MessageKind && !field.IsMap() && msg.Has(field) {
			if field.IsList() {
				// recursively handle a repeated message field
				list := msg.Get(field).List()
				for j := 0; j < list.Len(); j++ {
					item := list.Get(j)
					elementPath := fieldPath + "[" + strconv.Itoa(j) + "]"
					checkReadOnlyFieldsSet(item.Message(), elementPath, violations)
				}
			} else {
				// Handle singular message fields
				checkReadOnlyFieldsSet(msg.Get(field).Message(), fieldPath, violations)
			}
		}
	}
}

func isReadOnly(field protoreflect.FieldDescriptor) bool {
	// Get field options
	opts := field.Options()
	if opts == nil {
		return false
	}

	if schema, ok := proto.GetExtension(opts, openapi_v3.E_Property).(*openapi_v3.Schema); ok {
		return schema.GetReadOnly()
	}

	return false
}
