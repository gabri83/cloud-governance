package governance

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAnalysisAndDownload(t *testing.T) {
	for _, route := range []string{"/api/analyze", "/api/fixes"} {
		input := Input{Files: []File{{"nested/main.tf", `resource "aws_ebs_volume" "disk" { encrypted = false }`}}}
		data, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", route, bytes.NewReader(data))
		req.Host = "localhost"
		rec := httptest.NewRecorder()
		NewHandler().ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", route, rec.Code, rec.Body)
		}
		if route == "/api/fixes" {
			reader, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
			if err != nil {
				t.Fatal(err)
			}
			if len(reader.File) != 2 || reader.File[0].Name != "nested/main.tf" {
				t.Fatal("archive lost paths or review notes")
			}
		} else {
			var result FixResult
			if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if len(result.Findings) != 5 || !strings.Contains(result.Files[0].Code, "encrypted = true") {
				t.Fatalf("%+v", result)
			}
		}
	}
}
