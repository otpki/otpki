package interceptors

import (
	"context"
	"errors"
	"fmt"
	"strings"

	validate "buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"buf.build/go/protovalidate"
	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type ValidateConfig struct {
	SkipMethods map[string]bool
	DebugMode   bool
}

func DefaultValidateConfig() *ValidateConfig {
	return &ValidateConfig{
		SkipMethods: make(map[string]bool),
		DebugMode:   false,
	}
}

func ValidateInterceptor(validator protovalidate.Validator, config *ValidateConfig) connect.ServerInterceptor {
	if config == nil {
		config = DefaultValidateConfig()
	}

	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			if config.SkipMethods[spec.Procedure] {
				return next(ctx, spec, stream)
			}
			return next(ctx, spec, serverStream{
				ServerStream: stream,
				receive: func(msg any) error {
					if err := stream.Receive(msg); err != nil {
						return err
					}
					return validateMessage(ctx, validator, config, spec.Procedure, msg)
				},
			})
		}
	}
}

func validateMessage(ctx context.Context, validator protovalidate.Validator, config *ValidateConfig, procedure string, msg any) error {
	if msg == nil {
		return nil
	}

	protoMsg, ok := msg.(proto.Message)
	if !ok {
		return nil
	}

	fieldMask := fieldMaskFromMessage(protoMsg)
	err := validateWithFieldMask(validator, protoMsg, fieldMask)
	if err == nil {
		return nil
	}
	if config.DebugMode {
		detailMsg := fmt.Sprintf(
			"Validation failed for %s: %v (with field mask: %v)",
			procedure,
			err,
			fieldMask != nil,
		)
		return oopsie.Code(connect.CodeInvalidArgument).Public(publicValidationMessage(err)).In("validation").Errorf(ctx, "%s", detailMsg)
	}
	return oopsie.Code(connect.CodeInvalidArgument).Public(publicValidationMessage(err)).In("validation").Wrap(ctx, err)
}

// publicValidationMessage summarizes protovalidate violations for API callers
// (for example "invalid request: key_config.name: value is required"). Anything
// that is not a field violation keeps the generic message.
func publicValidationMessage(err error) string {
	var validationErr *protovalidate.ValidationError
	if !errors.As(err, &validationErr) {
		return "invalid request"
	}
	parts := make([]string, 0, len(validationErr.Violations))
	for _, violation := range validationErr.Violations {
		parts = append(parts, violation.String())
	}
	if len(parts) == 0 {
		return "invalid request"
	}
	return "invalid request: " + strings.Join(parts, "; ")
}

func fieldMaskFromMessage(msg proto.Message) *fieldmaskpb.FieldMask {
	reflectMsg := msg.ProtoReflect()
	fields := reflectMsg.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		field := fields.Get(i)
		if field.Kind() != protoreflect.MessageKind ||
			string(field.Message().FullName()) != "google.protobuf.FieldMask" ||
			!reflectMsg.Has(field) {
			continue
		}
		fieldMaskValue := reflectMsg.Get(field)
		if fieldMaskValue.IsValid() && fieldMaskValue.Message().IsValid() {
			if maskMsg, ok := fieldMaskValue.Message().Interface().(*fieldmaskpb.FieldMask); ok && maskMsg != nil {
				return maskMsg
			}
		}
	}
	return nil
}

func validateWithFieldMask(validator protovalidate.Validator, msg proto.Message, mask *fieldmaskpb.FieldMask) error {
	var err error

	// if no field mask is provided, perform normal validation
	if mask == nil || len(mask.Paths) == 0 {
		err = validator.Validate(msg)
		return ignoreOptionalZeroStringUUIDViolations(err)
	}

	// first, validate that the field mask is valid for this message
	normalizedMask := proto.CloneOf(mask)
	normalizedMask.Normalize()

	// create a field mask filter
	filter := newFieldMaskFilter(normalizedMask, msg.ProtoReflect().Descriptor())

	// validate using the filter to only check fields in the mask
	err = validator.Validate(msg, protovalidate.WithFilter(filter))
	return ignoreOptionalZeroStringUUIDViolations(err)
}

func ignoreOptionalZeroStringUUIDViolations(err error) error {
	if err == nil {
		return nil
	}

	var validationErr *protovalidate.ValidationError
	if !errors.As(err, &validationErr) {
		return err
	}

	kept := make([]*protovalidate.Violation, 0, len(validationErr.Violations))
	for _, violation := range validationErr.Violations {
		if shouldIgnoreZeroStringUUIDViolation(violation) {
			continue
		}
		kept = append(kept, violation)
	}
	if len(kept) == 0 {
		return nil
	}
	if len(kept) == len(validationErr.Violations) {
		return err
	}
	return &protovalidate.ValidationError{Violations: kept}
}

func shouldIgnoreZeroStringUUIDViolation(violation *protovalidate.Violation) bool {
	if violation == nil ||
		violation.RuleDescriptor == nil ||
		violation.FieldDescriptor == nil ||
		violation.FieldDescriptor.Kind() != protoreflect.StringKind ||
		string(violation.RuleDescriptor.FullName()) != "buf.validate.StringRules.uuid" ||
		!violation.FieldValue.IsValid() ||
		violation.FieldValue.String() != "" {
		return false
	}

	return !violation.FieldDescriptor.HasPresence() && !fieldHasRequiredRule(violation.FieldDescriptor)
}

func fieldHasRequiredRule(field protoreflect.FieldDescriptor) bool {
	if field == nil {
		return false
	}

	options := field.Options()
	if options == nil || !proto.HasExtension(options, validate.E_Field) {
		return false
	}

	rules, ok := proto.GetExtension(options, validate.E_Field).(*validate.FieldRules)
	return ok && rules.GetRequired()
}

type fieldMaskFilter struct {
	root      protoreflect.MessageDescriptor
	maskPaths map[string]bool
}

func newFieldMaskFilter(mask *fieldmaskpb.FieldMask, root protoreflect.MessageDescriptor) *fieldMaskFilter {
	// create a map of paths and parent paths for the filter
	maskPaths := make(map[string]bool)
	for _, path := range mask.Paths {
		maskPaths[path] = true

		parts := strings.Split(path, ".")
		for i := 1; i < len(parts); i++ {
			parentPath := strings.Join(parts[:i], ".")
			maskPaths[parentPath] = true
		}
	}

	return &fieldMaskFilter{
		root:      root,
		maskPaths: maskPaths,
	}
}

func (f *fieldMaskFilter) ShouldValidate(_ protoreflect.Message, descriptor protoreflect.Descriptor) bool {
	// always validate messages
	if _, ok := descriptor.(protoreflect.MessageDescriptor); ok {
		return true
	}

	// only filter field descriptors
	fd, ok := descriptor.(protoreflect.FieldDescriptor)
	// if not a field descriptor, allow validation
	if !ok {
		return true
	}
	if fd.ContainingMessage() == f.root {
		return true
	}
	fieldPath := string(fd.Name())

	// check if this field is directly in the mask
	if f.maskPaths[fieldPath] {
		return true
	}

	// for message fields, check if any nested fields are in the mask via prefix match
	if fd.Kind() == protoreflect.MessageKind && !fd.IsMap() && !fd.IsList() {
		prefixToCheck := fieldPath + "."
		for path := range f.maskPaths {
			if strings.HasPrefix(path, prefixToCheck) {
				return true
			}
		}
	}

	// this field isn't in the mask and doesn't have nested fields in the mask
	return false
}
