package api

import (
	"io"
	"maps"
	"net/http"
	"net/url"
	"strconv"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"connectrpc.com/connect/v2/connectinprocess"
	coreimporterv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/public/importer/v1"
	"github.com/otpki/otpki/gen/otpki/public/importer/v1/importerv1connect"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	importerRawImportPath       = "/v1/issuance/importer/import/raw"
	importerMultipartImportPath = "/v1/issuance/importer/import/raw/multipart"
	importerMultipartFormMemory = 32 << 20
)

// RegisterImporterHTTPRoutes adapts file uploads to the same Connect handler used
// by RPC clients, including its authentication and validation interceptors.
func RegisterImporterHTTPRoutes(mux *http.ServeMux, server *connect.Server) {
	client := importerv1connect.NewImporterServiceClient(connect.NewClient(connectinprocess.New(server)))
	errors := connecthttp.NewErrorWriter()
	for _, path := range []string{importerRawImportPath, importerMultipartImportPath} {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			message, err := readUpload(r)
			if err != nil {
				_ = errors.Write(w, r, connect.NewError(connect.CodeInvalidArgument, err.Error()).WithCause(err))
				return
			}
			ctx, info := connect.NewClientContext(r.Context())
			for key, values := range r.Header {
				info.RequestHeader().SetValues(key, values)
			}
			response, err := client.ImportDataRaw(ctx, message)
			maps.Insert(w.Header(), info.ResponseHeader().All())
			if err != nil {
				_ = errors.Write(w, r, err)
				return
			}
			body, err := protojson.Marshal(response)
			if err != nil {
				_ = errors.Write(w, r, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(body) // #nosec G705
		})
	}
}

func readUpload(r *http.Request) (*importerv1.ImportDataRawRequest, error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, err
	}
	var reader io.Reader = r.Body
	if r.URL.Path == importerMultipartImportPath {
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
		// #nosec G120 -- The reverse proxy controls total upload size; multipart parsing bounds form memory and spills large file parts to disk.
		if err := r.ParseMultipartForm(importerMultipartFormMemory); err != nil {
			return nil, err
		}
		values = r.Form
		file, _, err := r.FormFile("attachment")
		if err != nil {
			file, _, err = r.FormFile("file")
		}
		if err != nil {
			return nil, err
		}
		defer func() { _ = file.Close() }()
		reader = file
	}
	options := &coreimporterv1.ImportOptions{}
	if value := values.Get("options.conflict_strategy"); value != "" {
		if err := protojson.Unmarshal([]byte(`{"conflict_strategy":`+strconv.Quote(value)+`}`), options); err != nil {
			return nil, err
		}
	}
	if value := values.Get("options.dry_run"); value != "" {
		var err error
		options.DryRun, err = strconv.ParseBool(value)
		if err != nil {
			return nil, err
		}
	}
	data, err := io.ReadAll(reader)
	return &importerv1.ImportDataRawRequest{Data: data, Options: options}, err
}
