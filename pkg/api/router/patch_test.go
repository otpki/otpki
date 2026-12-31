package router

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"buf.build/go/protovalidate"
	profilev1 "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity_profile/v1"
	"github.com/otpki/otpki/gen/otpki/public/issuance/end_entity_profile/v1/end_entity_profilev1connect"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	_ "google.golang.org/protobuf/types/known/structpb"
)

type patchProfileHandler struct {
	end_entity_profilev1connect.UnimplementedEndEntityProfileServiceHandler
	received *profilev1.UpdateEndEntityProfileRequest
}

func (h *patchProfileHandler) UpdateEndEntityProfile(_ context.Context, req *profilev1.UpdateEndEntityProfileRequest) (*profilev1.UpdateEndEntityProfileResponse, error) {
	h.received = req
	return &profilev1.UpdateEndEntityProfileResponse{}, nil
}

func TestAutomaticPatchMasks(t *testing.T) {
	validator, err := protovalidate.New()
	if err != nil {
		t.Fatal(err)
	}
	const path = "/v1/issuance/profiles/end-entity/00000000-0000-4000-8000-000000000001"
	for _, test := range []struct {
		name, method, query, body   string
		paths                       []string
		compressed, native, invalid bool
	}{
		{name: "partial update before validation", body: `{"description":"updated"}`, paths: []string{"description"}},
		{name: "explicit defaults", body: `{"description":"","passwordRequired":false,"allowedRequests":0}`, paths: []string{"allowed_requests", "description", "password_required"}},
		{name: "proto names", body: `{"allow_renewal_before_expiration_days":0}`, paths: []string{"allow_renewal_before_expiration_days"}},
		{name: "null clears message", body: `{"passwordExpiration":null}`, paths: []string{"password_expiration"}},
		{name: "empty list", body: `{"availablePublisherIds":[]}`, paths: []string{"available_publisher_ids"}},
		{name: "unknown fields discarded", body: `{"description":"","unknown":true}`, paths: []string{"description"}},
		{name: "explicit mask wins", query: "?update_mask=name", body: `{"name":"changed","description":""}`, paths: []string{"name"}},
		{name: "explicit mask paths", query: "?update_mask.paths=name", body: `{"name":"changed","description":""}`, paths: []string{"name"}},
		{name: "JSON mask name", query: "?updateMask=allowRenewalBeforeExpirationDays", body: `{"allowRenewalBeforeExpirationDays":0,"description":""}`, paths: []string{"allow_renewal_before_expiration_days"}},
		{name: "explicit empty mask", query: "?update_mask=", body: `{"name":"valid","providerId":"x509"}`, invalid: true},
		{name: "compressed JSON", body: `{"description":""}`, paths: []string{"description"}, compressed: true},
		{name: "selected fields validated", body: `{"name":"ab"}`, invalid: true},
		{name: "malformed JSON", body: `{"description":`, invalid: true},
		{name: "PUT unchanged", method: http.MethodPut, body: `{"name":"valid","providerId":"x509"}`},
		{name: "Connect unchanged", native: true, body: `{"profile":{"name":"valid","providerId":"x509"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := &patchProfileHandler{}
			service := reg.NewService(end_entity_profilev1connect.EndEntityProfileServiceName, end_entity_profilev1connect.RegisterEndEntityProfileServiceHandler,
				end_entity_profilev1connect.EndEntityProfileServiceHandler(handler), interceptors.ErrorInterceptor(), interceptors.ValidateInterceptor(validator, nil))
			mux := http.NewServeMux()
			if err := RegisterHandlers(mux, reg.NewServiceRegistry(map[string]*reg.ServiceConfig{service.Name: service})); err != nil {
				t.Fatal(err)
			}
			method := test.method
			if method == "" {
				method = http.MethodPatch
			}
			endpoint := path + test.query
			if test.native {
				method = http.MethodPost
				endpoint = end_entity_profilev1connect.EndEntityProfileServiceUpdateEndEntityProfileProcedure
			}
			body := []byte(test.body)
			if test.compressed {
				var compressed bytes.Buffer
				writer := gzip.NewWriter(&compressed)
				_, _ = writer.Write(body)
				if err := writer.Close(); err != nil {
					t.Fatal(err)
				}
				body = compressed.Bytes()
			}
			r := httptest.NewRequest(method, endpoint, bytes.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			if test.compressed {
				r.Header.Set("Content-Encoding", "gzip")
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if test.invalid {
				if w.Code != http.StatusBadRequest || handler.received != nil {
					t.Fatalf("invalid PATCH: %d %s", w.Code, w.Body)
				}
				return
			}
			if w.Code != http.StatusOK {
				t.Fatalf("request: %d %s", w.Code, w.Body)
			}
			mask := handler.received.GetUpdateMask()
			if !slices.Equal(test.paths, mask.GetPaths()) {
				t.Fatalf("mask = %v, want %v", mask, test.paths)
			}
			if want := len(test.paths) > 0; (mask != nil) != want {
				t.Fatalf("mask presence = %v, want %v", mask != nil, want)
			}
			if !test.native && handler.received.GetProfile().GetId() != "00000000-0000-4000-8000-000000000001" {
				t.Fatal("path binding lost")
			}
		})
	}
}

func TestPatchMaskNestedFields(t *testing.T) {
	// A descriptor with ordinary nested messages, lists, maps, and a Struct lets
	// these cases be tested independently of any particular OTPKI resource.
	field := func(name string, number int32, kind descriptorpb.FieldDescriptorProto_Type, typeName string, repeated bool) *descriptorpb.FieldDescriptorProto {
		result := &descriptorpb.FieldDescriptorProto{Name: new(name), Number: new(number), Type: kind.Enum()}
		if typeName != "" {
			result.TypeName = new(typeName)
		}
		if repeated {
			result.Label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()
		}
		return result
	}
	file, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name: new("patch_test.proto"), Package: new("patchtest"), Syntax: new("proto3"),
		Dependency: []string{"google/protobuf/struct.proto"},
		MessageType: []*descriptorpb.DescriptorProto{
			{Name: new("Child"), Field: []*descriptorpb.FieldDescriptorProto{
				field("display_name", 1, descriptorpb.FieldDescriptorProto_TYPE_STRING, "", false),
				field("enabled", 2, descriptorpb.FieldDescriptorProto_TYPE_BOOL, "", false),
			}},
			{Name: new("Resource"), Field: []*descriptorpb.FieldDescriptorProto{
				field("child", 1, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE, ".patchtest.Child", false),
				field("children", 2, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE, ".patchtest.Child", true),
				field("labels", 3, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE, ".patchtest.Resource.LabelsEntry", true),
				field("metadata", 4, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE, ".google.protobuf.Struct", false),
			}, NestedType: []*descriptorpb.DescriptorProto{{
				Name: new("LabelsEntry"), Options: &descriptorpb.MessageOptions{MapEntry: new(true)},
				Field: []*descriptorpb.FieldDescriptorProto{
					field("key", 1, descriptorpb.FieldDescriptorProto_TYPE_STRING, "", false),
					field("value", 2, descriptorpb.FieldDescriptorProto_TYPE_STRING, "", false),
				},
			}}},
		},
	}, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := file.Messages().ByName(protoreflect.Name("Resource"))
	for _, test := range []struct {
		body string
		want []string
	}{
		{`{"child":{"displayName":"","enabled":false}}`, []string{"child.display_name", "child.enabled"}},
		{`{"child":{"display_name":""}}`, []string{"child.display_name"}},
		{`{"child":null}`, []string{"child"}},
		{`{"child":{}}`, []string{"child"}},
		{`{"child":{"unknown":true}}`, nil},
		{`{"children":[{"displayName":"one"}]}`, []string{"children"}},
		{`{"labels":{"key":"value"}}`, []string{"labels"}},
		{`{"metadata":{"arbitrary":{"nested":null}}}`, []string{"metadata"}},
	} {
		t.Run(test.body, func(t *testing.T) {
			paths, err := patchMaskPaths([]byte(test.body), descriptor)
			if err != nil {
				t.Fatal(err)
			}
			slices.Sort(paths)
			if !slices.Equal(paths, test.want) {
				t.Fatalf("paths = %s, want %v", strings.Join(paths, ","), test.want)
			}
		})
	}
}
