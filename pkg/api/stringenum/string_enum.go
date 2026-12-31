package stringenum

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"unicode"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

var (
	StringValueOption protoreflect.ExtensionType

	// Caches for enum mappings - using sync.Map for thread safety
	EnumValueToString sync.Map // map[protoreflect.EnumType]map[int32]string
	EnumStringToValue sync.Map // map[protoreflect.EnumType]map[string]int32
	// Cache mapping enum descriptors to their corresponding enum types
	EnumDescriptorCache sync.Map // map[protoreflect.EnumDescriptor]protoreflect.EnumType
	buildMappingsOnce   sync.Once
)

func BuildStringEnumMappings() {
	buildMappingsOnce.Do(func() {
		// find the string_value and string_enum extensions by their fully qualified names
		protoregistry.GlobalTypes.RangeExtensions(func(xt protoreflect.ExtensionType) bool {
			extFullName := string(xt.TypeDescriptor().FullName())

			// Look up the string_value extension using its full name
			if extFullName == "otpki.common.api.v1.string_value" {
				StringValueOption = xt
			}

			return true
		})

		// pre-populate the enum descriptor cache
		protoregistry.GlobalTypes.RangeEnums(func(et protoreflect.EnumType) bool {
			// add to descriptor cache
			EnumDescriptorCache.Store(et.Descriptor(), et)
			// also build the enum mappings for each type
			buildEnumMappings(et)
			return true
		})
	})
}

// UnmarshalJSON converts annotated string enum values to their numeric values
// before using encoding/json. Unlike protojson, this preserves the distinction
// between omitted and explicitly empty slices in generated Go messages.
func UnmarshalJSON(data []byte, message proto.Message) error {
	BuildStringEnumMappings()

	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	convertStringsToEnums(value, message.ProtoReflect().Descriptor())

	normalized, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return json.Unmarshal(normalized, message)
}

// MarshalJSON marshals a protobuf message using protobuf field names and the
// configured string representation for annotated enum fields. It is transport
// neutral and can be used by raw HTTP protocols as well as RPC gateways.
func MarshalJSON(message proto.Message) ([]byte, error) {
	BuildStringEnumMappings()

	original, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(message)
	if err != nil {
		return nil, err
	}

	var value any
	if err := json.Unmarshal(original, &value); err != nil {
		return nil, err
	}
	convertEnumsToStrings(value, message.ProtoReflect().Descriptor())
	return json.Marshal(value)
}

func convertEnumsToStrings(data any, descriptor protoreflect.MessageDescriptor) {
	object, ok := data.(map[string]any)
	if !ok {
		return
	}

	for fieldName, value := range object {
		field := descriptor.Fields().ByName(protoreflect.Name(fieldName))
		if field == nil {
			field = descriptor.Fields().ByJSONName(fieldName)
		}
		if field == nil {
			continue
		}

		if field.IsList() {
			items, ok := value.([]any)
			if !ok {
				continue
			}
			switch field.Kind() {
			case protoreflect.EnumKind:
				for i, item := range items {
					items[i] = enumJSONValue(item, field.Enum())
				}
			case protoreflect.MessageKind:
				for _, item := range items {
					convertEnumsToStrings(item, field.Message())
				}
			}
			continue
		}

		switch field.Kind() {
		case protoreflect.EnumKind:
			object[fieldName] = enumJSONValue(value, field.Enum())
		case protoreflect.MessageKind:
			convertEnumsToStrings(value, field.Message())
		}
	}
}

func enumJSONValue(value any, descriptor protoreflect.EnumDescriptor) any {
	name, ok := value.(string)
	if !ok {
		return value
	}
	enumValue := descriptor.Values().ByName(protoreflect.Name(name))
	if enumValue == nil {
		return value
	}
	return GetEnumValueAsString(descriptor, int32(enumValue.Number()))
}

// GetEnumStringFromValue returns the string representation of an enum value
func GetEnumStringFromValue(enumType protoreflect.EnumType, value int32) string {
	if valuesMap, ok := EnumValueToString.Load(enumType); ok {
		if m, ok := valuesMap.(map[int32]string); ok {
			if strValue, exists := m[value]; exists {
				if strings.Contains(strings.ToLower(strValue), "unspecified") {
					return ""
				}
				return strValue
			}
		}
	}

	// default fallback
	return fmt.Sprintf("%d", value)
}

// GetEnumValueFromString returns the enum value from a string representation
func GetEnumValueFromString(enumType protoreflect.EnumType, strValue string) (int32, bool) {
	if valuesMap, ok := EnumStringToValue.Load(enumType); ok {
		if m, ok := valuesMap.(map[string]int32); ok {
			if intValue, exists := m[strValue]; exists {
				return intValue, true
			}
		}
	}
	// default to unspecified (and could not find)
	return 0, false
}

// GetEnumTypeFromDescriptor attempts to find the EnumType for a given EnumDescriptor
func GetEnumTypeFromDescriptor(enumDesc protoreflect.EnumDescriptor) (protoreflect.EnumType, bool) {
	// first check the cache
	if enumType, ok := EnumDescriptorCache.Load(enumDesc); ok {
		if cached, valid := enumType.(protoreflect.EnumType); valid {
			return cached, true
		}
	}

	// if not in cache, search in the registry
	var foundType protoreflect.EnumType
	var found bool

	protoregistry.GlobalTypes.RangeEnums(func(et protoreflect.EnumType) bool {
		if et.Descriptor() == enumDesc {
			foundType = et
			found = true
			return false // stop range
		}
		return true // continue range
	})

	// if found, update the cache for next time
	if found {
		EnumDescriptorCache.Store(enumDesc, foundType)
	}

	return foundType, found
}

// GetEnumValueAsString gets string value for enum without requiring EnumType
func GetEnumValueAsString(enumDesc protoreflect.EnumDescriptor, valueInt int32) string {
	// first try to get a proper EnumType for full functionality
	if enumType, ok := GetEnumTypeFromDescriptor(enumDesc); ok {
		return GetEnumStringFromValue(enumType, valueInt)
	}

	// fallback: search through the enum descriptor's values
	values := enumDesc.Values()
	for i := 0; i < values.Len(); i++ {
		valueDesc := values.Get(i)
		if int32(valueDesc.Number()) == valueInt {
			// check for string_value option
			if StringValueOption != nil {
				if strVal, ok := proto.GetExtension(valueDesc.Options(), StringValueOption).(string); ok && strVal != "" {
					return strVal
				}
			}
			// fallback to the name
			return string(valueDesc.Name())
		}
	}

	// ultimate fallback
	return fmt.Sprintf("%d", valueInt)
}

// buildEnumMappings builds mappings between enum values and their string representations
func buildEnumMappings(et protoreflect.EnumType) {
	// skip if already built
	if _, ok := EnumValueToString.Load(et); ok {
		return
	}

	// Create maps to store the values and strings
	valueMap := make(map[int32]string)
	stringMap := make(map[string]int32)

	enumDesc := et.Descriptor()
	values := enumDesc.Values()

	for i := 0; i < values.Len(); i++ {
		value := values.Get(i)
		intValue := int32(value.Number())
		originalName := string(value.Name())

		// check if this enum value has a custom string representation
		stringOpt := proto.GetExtension(value.Options(), StringValueOption)

		var stringValue string
		if strVal, ok := stringOpt.(string); ok && strVal != "" {
			stringValue = strVal
		} else { // default to the protobuf enum name without prefix
			// convert enum type name to expected prefix format (e.g., RevocationReasonCode -> REVOCATION_REASON_CODE_)
			prefix := enumTypeToPrefix(string(enumDesc.Name()))

			// remove the prefix if present
			if strings.HasPrefix(originalName, prefix) {
				stringValue = originalName[len(prefix):]
			} else {
				// if all else fails, use the original name
				stringValue = originalName
			}
		}

		// stringValue is what we'll use for marshaling
		valueMap[intValue] = stringValue

		// for unmarshaling
		// accept both the custom string
		stringMap[stringValue] = intValue
		// accept original name
		stringMap[originalName] = intValue
		// accept lowercase version of the original enum name
		stringMap[strings.ToLower(originalName)] = intValue
		// accept string representation of the numeric value
		stringMap[fmt.Sprintf("%d", intValue)] = intValue
	}

	// Store the maps in the sync.Maps
	EnumValueToString.Store(et, valueMap)
	EnumStringToValue.Store(et, stringMap)
}

// enumTypeToPrefix converts an enum type name to the expected prefix format
// For example: "RevocationReasonCode" -> "REVOCATION_REASON_CODE_"
func enumTypeToPrefix(typeName string) string {
	// add underscore before each capital letter and convert to uppercase
	var result strings.Builder
	for i, r := range typeName {
		if i > 0 && unicode.IsUpper(r) {
			result.WriteRune('_')
		}
		result.WriteRune(unicode.ToUpper(r))
	}

	// add trailing underscore
	return result.String() + "_"
}

// convertStringsToEnums converts string values to enum values in a generic data structure
func convertStringsToEnums(data any, descriptor protoreflect.MessageDescriptor) {
	switch v := data.(type) {
	// handle generic json object
	case map[string]any:
		for jsonName, value := range v {
			// try to find the corresponding field descriptor
			var fieldDescriptor protoreflect.FieldDescriptor

			// check each field to find a matching JSON name
			for i := 0; i < descriptor.Fields().Len(); i++ {
				field := descriptor.Fields().Get(i)
				if field.JSONName() == jsonName {
					fieldDescriptor = field
					break
				}
			}

			if fieldDescriptor == nil {
				continue
			}

			// handle nested message fields
			if fieldDescriptor.Kind() == protoreflect.MessageKind && !fieldDescriptor.IsMap() {
				if nestedDescriptor := fieldDescriptor.Message(); nestedDescriptor != nil {
					if fieldDescriptor.IsList() {
						if list, ok := value.([]any); ok {
							for _, item := range list {
								convertStringsToEnums(item, nestedDescriptor)
							}
						}
					} else {
						convertStringsToEnums(value, nestedDescriptor)
					}
				}
				continue
			}

			// process enum fields
			if fieldDescriptor.Kind() == protoreflect.EnumKind {
				// find the enum type
				enumType, err := protoregistry.GlobalTypes.FindEnumByName(fieldDescriptor.Enum().FullName())
				if err != nil {
					continue
				}

				if fieldDescriptor.IsList() {
					// handle repeated enum fields
					if list, ok := value.([]any); ok {
						for i, item := range list {
							if strValue, ok := item.(string); ok {
								// convert string to enum value
								if intValue, found := GetEnumValueFromString(enumType, strValue); found {
									// Update in place
									list[i] = float64(intValue) // JSON numbers are parsed as float64
								}
							}
						}
					}
				} else {
					// handle single enum field
					if strValue, ok := value.(string); ok {
						// convert string to enum value
						if intValue, found := GetEnumValueFromString(enumType, strValue); found {
							// update in place
							v[jsonName] = float64(intValue) // JSON numbers are parsed as float64
						}
					}
				}
			}
		}
	// handle JSON array
	case []any:
		for _, item := range v {
			convertStringsToEnums(item, descriptor)
		}
	}
}
