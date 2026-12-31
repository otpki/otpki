package local

import (
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Determine if the export query intends to export all rows for all models
func isQueryAll(query *importerv1.ExportPagination) bool {
	all := true
	query.ProtoReflect().Range(func(protoreflect.FieldDescriptor, protoreflect.Value) bool {
		all = false
		return false
	})
	return all
}
