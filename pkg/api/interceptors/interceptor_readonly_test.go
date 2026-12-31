package interceptors

import (
	"context"
	"fmt"
	"testing"

	"connectrpc.com/connect/v2"
	openapiv3 "github.com/google/gnostic-models/openapiv3"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
)

// TestReadOnlyFieldInterceptor tests the readonly interceptor functionality
func TestReadOnlyFieldInterceptor(t *testing.T) {
	// Create a mock request with a message that has read-only fields
	mockMsg := &mockMessage{
		readOnlyField: "readonly-value",
		normalField:   "normal-value",
		nestedMsg: &mockNestedMessage{
			readOnlyNestedField: "nested-readonly-value",
			normalNestedField:   "nested-normal-value",
		},
		repeatedMsgs: []*mockNestedMessage{
			{
				readOnlyNestedField: "repeated-readonly-1",
				normalNestedField:   "repeated-normal-1",
			},
			{
				readOnlyNestedField: "repeated-readonly-2",
				normalNestedField:   "repeated-normal-2",
			},
		},
	}

	// Create the interceptor
	interceptor := ReadOnlyFieldInterceptor()

	// Create a mock connect request
	stream := &mockRequestStream{message: mockMsg}

	// Create a mock next function that just returns the response
	nextFunc := func(ctx context.Context, _ connect.Spec, stream connect.ServerStream) error {
		var msg mockMessage
		if err := stream.Receive(&msg); err != nil {
			return err
		}
		// Check if the context has read-only violations
		violations := GetReadOnlyViolations(ctx)
		if violations == nil {
			t.Fatal("Expected read-only violations in context, but got nil")
		}

		// Verify the violations
		assert.Equal(t, 4, len(violations), "Should have 4 read-only violations")

		// Check field names and paths
		foundPaths := make(map[string]bool)
		for _, v := range violations {
			foundPaths[v.Path] = true
			assert.Contains(t, v.FieldName, "readOnly", "Violation field name should contain 'readOnly'")
		}

		// Verify expected paths are in the violations
		assert.True(t, foundPaths["readOnlyField"], "Should have violation for readOnlyField")
		assert.True(t, foundPaths["nestedMsg.readOnlyNestedField"], "Should have violation for nested readOnlyNestedField")
		assert.True(t, foundPaths["repeatedMsgs[0].readOnlyNestedField"], "Should have violation for repeatedMsgs[0].readOnlyNestedField")
		assert.True(t, foundPaths["repeatedMsgs[1].readOnlyNestedField"], "Should have violation for repeatedMsgs[1].readOnlyNestedField")

		return nil
	}

	// Execute the interceptor
	wrappedFunc := interceptor(nextFunc)
	err := wrappedFunc(t.Context(), connect.Spec{}, stream)

	// Verify results
	assert.NoError(t, err, "Interceptor should not return an error")
}

// TestGetReadOnlyViolations tests the GetReadOnlyViolations function
func TestGetReadOnlyViolations(t *testing.T) {
	// Create a context with read-only violations
	violations := ReadOnlyViolations{
		{FieldName: "test.field", Path: "test.field"},
		{FieldName: "another.field", Path: "parent.another.field"},
	}

	ctx := context.WithValue(t.Context(), readOnlyCtxKey{}, violations)

	// Get violations from context
	retrievedViolations := GetReadOnlyViolations(ctx)

	// Verify violations were correctly retrieved
	assert.Equal(t, 2, len(retrievedViolations), "Should retrieve 2 violations")
	assert.Equal(t, "test.field", retrievedViolations[0].FieldName)
	assert.Equal(t, "another.field", retrievedViolations[1].FieldName)

	// Test with empty context
	emptyCtx := t.Context()
	emptyViolations := GetReadOnlyViolations(emptyCtx)
	assert.Nil(t, emptyViolations, "Should return nil for context with no violations")
}

// TestFindReadOnlyViolations tests the findReadOnlyViolations function
func TestFindReadOnlyViolations(t *testing.T) {
	// Test with a nil message
	violations := findReadOnlyViolations(nil)
	assert.Empty(t, violations, "Should return empty violations for nil message")

	// Test with a non-proto message
	violations = findReadOnlyViolations("not a proto message")
	assert.Empty(t, violations, "Should return empty violations for non-proto message")

	// Test with a message that has read-only fields
	mockMsg := &mockMessage{
		readOnlyField: "readonly-value",
		normalField:   "normal-value",
	}
	violations = findReadOnlyViolations(mockMsg)
	assert.NotEmpty(t, violations, "Should return violations for message with read-only fields")
	// Note: This may be 0 if the mock implementation doesn't work correctly
	if len(violations) > 0 {
		assert.Equal(t, "mock.readOnlyField", violations[0].FieldName)
	}
}

// Mock types for testing

// mockMessage implements the proto.Message interface with read-only fields
type mockMessage struct {
	readOnlyField string
	normalField   string
	nestedMsg     *mockNestedMessage
	repeatedMsgs  []*mockNestedMessage
}

func (m *mockMessage) ProtoReflect() protoreflect.Message {
	return &mockProtoMessage{msg: m}
}

// mockNestedMessage implements the proto.Message interface
type mockNestedMessage struct {
	readOnlyNestedField string
	normalNestedField   string
}

func (m *mockNestedMessage) ProtoReflect() protoreflect.Message {
	return &mockNestedProtoMessage{msg: m}
}

// Mock ProtoReflect implementation
type mockProtoMessage struct {
	protoreflect.Message
	msg *mockMessage
}

func (m *mockProtoMessage) Descriptor() protoreflect.MessageDescriptor {
	return &mockMessageDescriptor{}
}

func (m *mockProtoMessage) Has(_ protoreflect.FieldDescriptor) bool {
	// All fields are considered set
	return true
}

func (m *mockProtoMessage) Get(field protoreflect.FieldDescriptor) protoreflect.Value {
	name := field.Name()
	switch name {
	case "readOnlyField":
		return protoreflect.ValueOfString(m.msg.readOnlyField)
	case "normalField":
		return protoreflect.ValueOfString(m.msg.normalField)
	case "nestedMsg":
		return protoreflect.ValueOfMessage(m.msg.nestedMsg.ProtoReflect())
	case "repeatedMsgs":
		// Return a mock list for repeated fields
		return protoreflect.ValueOfList(&mockRepeatedList{msgs: m.msg.repeatedMsgs})
	default:
		return protoreflect.Value{}
	}
}

// Mock nested message ProtoReflect implementation
type mockNestedProtoMessage struct {
	protoreflect.Message
	msg *mockNestedMessage
}

func (m *mockNestedProtoMessage) Descriptor() protoreflect.MessageDescriptor {
	return &mockNestedMessageDescriptor{}
}

func (m *mockNestedProtoMessage) Has(_ protoreflect.FieldDescriptor) bool {
	// All fields are considered set
	return true
}

func (m *mockNestedProtoMessage) Get(field protoreflect.FieldDescriptor) protoreflect.Value {
	name := field.Name()
	switch name {
	case "readOnlyNestedField":
		return protoreflect.ValueOfString(m.msg.readOnlyNestedField)
	case "normalNestedField":
		return protoreflect.ValueOfString(m.msg.normalNestedField)
	default:
		return protoreflect.Value{}
	}
}

// Mock message descriptor
type mockMessageDescriptor struct {
	protoreflect.MessageDescriptor
}

func (m *mockMessageDescriptor) Fields() protoreflect.FieldDescriptors {
	return &mockFieldDescriptors{isNested: false}
}

// Mock nested message descriptor
type mockNestedMessageDescriptor struct {
	protoreflect.MessageDescriptor
}

func (m *mockNestedMessageDescriptor) Fields() protoreflect.FieldDescriptors {
	return &mockFieldDescriptors{isNested: true}
}

// Mock field descriptors
type mockFieldDescriptors struct {
	protoreflect.FieldDescriptors
	isNested bool
}

func (m *mockFieldDescriptors) Len() int {
	if m.isNested {
		return 2 // readOnlyNestedField, normalNestedField
	}
	return 4 // readOnlyField, normalField, nestedMsg, repeatedMsgs
}

func (m *mockFieldDescriptors) Get(i int) protoreflect.FieldDescriptor {
	if m.isNested {
		switch i {
		case 0:
			return &mockFieldDescriptor{name: "readOnlyNestedField", isReadOnly: true, number: 1}
		case 1:
			return &mockFieldDescriptor{name: "normalNestedField", isReadOnly: false, number: 2}
		}
	} else {
		switch i {
		case 0:
			return &mockFieldDescriptor{name: "readOnlyField", isReadOnly: true, number: 1}
		case 1:
			return &mockFieldDescriptor{name: "normalField", isReadOnly: false, number: 2}
		case 2:
			return &mockFieldDescriptor{name: "nestedMsg", isReadOnly: false, isMessage: true, number: 3}
		case 3:
			return &mockFieldDescriptor{name: "repeatedMsgs", isReadOnly: false, isMessage: true, isList: true, number: 4}
		}
	}
	return nil
}

// Mock field descriptor
type mockFieldDescriptor struct {
	protoreflect.FieldDescriptor
	name       string
	isReadOnly bool
	isMessage  bool
	isList     bool
	number     int
}

func (m *mockFieldDescriptor) Name() protoreflect.Name {
	return protoreflect.Name(m.name)
}

func (m *mockFieldDescriptor) Number() protoreflect.FieldNumber {
	return protoreflect.FieldNumber(m.number)
}

func (m *mockFieldDescriptor) FullName() protoreflect.FullName {
	return protoreflect.FullName("mock." + m.name)
}

func (m *mockFieldDescriptor) Kind() protoreflect.Kind {
	if m.isMessage {
		return protoreflect.MessageKind
	}
	return protoreflect.StringKind
}

func (m *mockFieldDescriptor) IsMap() bool {
	return false
}

func (m *mockFieldDescriptor) IsList() bool {
	return m.isList
}

// Options returns mock options that include a read-only schema extension
func (m *mockFieldDescriptor) Options() protoreflect.ProtoMessage {
	if !m.isReadOnly {
		return nil
	}
	opts := &descriptorpb.FieldOptions{}
	schema := &openapiv3.Schema{
		ReadOnly: true,
	}

	// Set the extension directly
	proto.SetExtension(opts, openapiv3.E_Property, schema)

	return opts
}

type mockRequestStream struct {
	connect.ServerStream
	message *mockMessage
}

func (s *mockRequestStream) Receive(msg any) error {
	message, ok := msg.(*mockMessage)
	if !ok || message == nil {
		return fmt.Errorf("expected *mockMessage, got %T", msg)
	}
	*message = *s.message
	return nil
}

// Mock repeated list
type mockRepeatedList struct {
	protoreflect.List
	msgs []*mockNestedMessage
}

func (l *mockRepeatedList) Len() int {
	return len(l.msgs)
}

func (l *mockRepeatedList) Get(i int) protoreflect.Value {
	if i < 0 || i >= len(l.msgs) {
		return protoreflect.Value{}
	}
	return protoreflect.ValueOfMessage(l.msgs[i].ProtoReflect())
}
