package localhelpers

import (
	"strings"

	"github.com/samber/oops"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// Applies update mask fields to generic proto msg
func ApplyMaskedFields[T proto.Message](
	existing T,
	update T,
	mask *fieldmaskpb.FieldMask,
) (T, error) {
	var zero T
	if any(existing) == nil {
		return zero, oops.New("existing message is required")
	}
	if any(update) == nil {
		return zero, oops.New("update message is required")
	}
	if mask == nil {
		return zero, oops.New("update mask is required")
	}
	if len(mask.GetPaths()) == 0 {
		return zero, oops.New("update mask must contain at least one path")
	}

	existingReflect := existing.ProtoReflect()
	if !existingReflect.IsValid() {
		return zero, oops.New("existing message is nil or invalid")
	}

	updateReflect := update.ProtoReflect()
	if !updateReflect.IsValid() {
		return zero, oops.New("update message is nil or invalid")
	}

	existingDescriptor := existingReflect.Descriptor()
	updateDescriptor := updateReflect.Descriptor()

	if existingDescriptor.FullName() != updateDescriptor.FullName() {
		return zero, oops.Errorf(
			"protobuf message types do not match: existing is %s, update is %s",
			existingDescriptor.FullName(),
			updateDescriptor.FullName(),
		)
	}

	normalizedMask := proto.CloneOf(mask)
	normalizedMask.Normalize()

	// Convert JSON-style field names (camelCase) to proto field names (snake_case).
	for i, path := range mask.GetPaths() {
		if existingDescriptor.Fields().ByName(protoreflect.Name(path)) == nil {
			if field := existingDescriptor.Fields().ByJSONName(path); field != nil {
				mask.Paths[i] = string(field.Name())
			}
		}
	}
	mask.Normalize()

	for i, path := range normalizedMask.GetPaths() {
		if existingDescriptor.Fields().ByName(protoreflect.Name(path)) == nil {
			if field := existingDescriptor.Fields().ByJSONName(path); field != nil {
				normalizedMask.Paths[i] = string(field.Name())
			}
		}
	}
	normalizedMask.Normalize()

	if !normalizedMask.IsValid(existing) {
		return zero, oops.Errorf(
			"invalid update mask for %s: %v",
			existingDescriptor.FullName(),
			normalizedMask.GetPaths(),
		)
	}

	for _, path := range normalizedMask.GetPaths() {
		if strings.ContainsRune(path, '.') {
			return zero, oops.Errorf(
				"nested update-mask path %q is not supported",
				path,
			)
		}
	}

	merged, ok := proto.Clone(existing).(T)
	if !ok {
		return zero, oops.Errorf("cloning %s", existingDescriptor.FullName())
	}
	updateClone := proto.Clone(update)

	dst := merged.ProtoReflect()
	src := updateClone.ProtoReflect()

	dstFields := dst.Descriptor().Fields()
	srcFields := src.Descriptor().Fields()

	for _, path := range normalizedMask.GetPaths() {
		dstField := dstFields.ByName(protoreflect.Name(path))
		if dstField == nil {
			// IsValid should make this unreachable.
			return zero, oops.Errorf("unknown update-mask field %q", path)
		}

		// Resolve the source descriptor independently. A descriptor belonging
		// to dst should not be passed directly to src.Has or src.Get.
		srcField := srcFields.ByNumber(dstField.Number())
		if srcField == nil {
			return zero, oops.Errorf(
				"field %q does not exist in update message",
				path,
			)
		}

		if src.Has(srcField) {
			// Replacement semantics.
			dst.Set(dstField, src.Get(srcField))
		} else {
			// Clears optional presence, messages, lists, maps, and resets
			// ordinary scalars to their protobuf default.
			dst.Clear(dstField)
		}
	}

	return merged, nil
}
