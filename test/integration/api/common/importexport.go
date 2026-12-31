package common

import (
	"bytes"
	"testing"

	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	importerPublicPB "github.com/otpki/otpki/gen/otpki/public/importer/v1"
	"github.com/otpki/otpki/test/integration/api"
	"github.com/otpki/otpki/test/tools"
	"google.golang.org/protobuf/encoding/protojson"
)

func ImportData(t *testing.T, client *api.Client, exportData *importerv1.ExportData) *importerPublicPB.ImportDataResponse {
	t.Helper()
	jsonReq, err := protojson.Marshal(exportData)
	tools.FatalIf(t, err)
	resp, data := client.Post(t, "/v1/issuance/importer/import", bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*importerPublicPB.ImportDataResponse](t, data)
}

func ExportData(t *testing.T, client *api.Client) *importerv1.ExportData {
	t.Helper()
	resp, data := client.Get(t, "/v1/issuance/importer/export")
	api.CheckResponse(t, resp, data, 200)
	msg := UnmarshalAnyProto[*importerPublicPB.ExportDataResponse](t, data)
	return msg.Data
}
