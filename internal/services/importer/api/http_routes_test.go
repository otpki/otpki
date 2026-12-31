package api

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadMultipartUploadCleansTemporaryFiles(t *testing.T) {
	for _, tc := range []struct {
		name, field, dryRun string
		size                int
		wantError           bool
	}{
		{name: "large attachment", field: "attachment", dryRun: "true", size: importerMultipartFormMemory + 1},
		{name: "file alias", field: "file", dryRun: "false", size: 1024},
		{name: "invalid options", field: "attachment", dryRun: "invalid", size: importerMultipartFormMemory + 1, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tempDir := t.TempDir()
			t.Setenv("TMPDIR", tempDir)
			payload := bytes.Repeat([]byte("x"), tc.size)
			var body bytes.Buffer
			writer := multipart.NewWriter(&body)
			file, err := writer.CreateFormFile(tc.field, "import.json")
			require.NoError(t, err)
			_, err = file.Write(payload)
			require.NoError(t, err)
			require.NoError(t, writer.Close())
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
				importerMultipartImportPath+"?options.dry_run="+tc.dryRun, &body)
			request.Header.Set("Content-Type", writer.FormDataContentType())
			result, err := readUpload(request)
			if tc.wantError {
				require.Error(t, err)
				require.Nil(t, result)
			} else {
				require.NoError(t, err)
				require.True(t, bytes.Equal(payload, result.Data))
				require.Equal(t, tc.dryRun == "true", result.Options.DryRun)
			}
			files, err := os.ReadDir(tempDir)
			require.NoError(t, err)
			require.Empty(t, files, "multipart spill files must be removed on success and error")
		})
	}
}
