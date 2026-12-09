package governance

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseHCL(t *testing.T) {
	code := `resource "aws_s3_bucket" "logs" {
  bucket = "braces-in-string-{}"
  tags = merge(var.tags, { Project = "demo" })
}
resource "google_storage_bucket" "other" {}
locals {
  message = <<-TEXT
    resource "aws_s3_bucket" "not_a_resource" {}
  TEXT
}
`
	p, err := Parse([]File{{"infra/main.tf", code}})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Resources) != 1 || p.Resources[0].Name != "logs" || p.Resources[0].Line != 1 || p.Resources[0].Block == nil {
		t.Fatalf("unexpected resources: %+v", p.Resources)
	}
	if p.Files[0].Code != code {
		t.Fatal("parser modified source")
	}
}

func TestParseInvalid(t *testing.T) {
	for _, files := range [][]File{
		nil, {{"main.tf", `resource "aws_s3_bucket" "logs" {`}},
		{{"main.tf", `resource "aws_s3_bucket" {}`}},
		{{"../main.tf", ""}}, {{"/main.tf", ""}}, {{"main.tf.json", "{}"}},
		{{"main.tf", ""}, {"main.tf", ""}},
		{{"main.tf", strings.Repeat(" ", MaxFileBytes+1)}}, make([]File, MaxFiles+1),
	} {
		if _, err := Parse(files); err == nil {
			t.Fatal("expected input rejection")
		}
	}
	_, err := Parse([]File{{"main.tf", `secret = fake-sensitive-value !`}})
	if err == nil || strings.Contains(err.Error(), "fake-sensitive-value") {
		t.Fatalf("expected sanitized error: %v", err)
	}
}

func TestRepositoryURL(t *testing.T) {
	for _, raw := range []string{
		"http://github.com/o/r", "https://example.com/o/r", "https://github.com@localhost/o/r",
		"https://github.com:443/o/r", "https://github.com/o/r/tree/main", "https://github.com/o/r?q=x", "https://github.com/o/%2e%2e",
	} {
		if _, err := repositoryName(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	if name, err := repositoryName("https://github.com/owner/repository.git"); err != nil || name != "owner/repository" {
		t.Fatalf("%q: %v", name, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestImportPublicRepository(t *testing.T) {
	sha := strings.Repeat("a", 40)
	code := `resource "aws_s3_bucket" "demo" {}`
	requests := 0
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests++
		if r.URL.Host != "api.github.com" || r.Header.Get("Authorization") != "" {
			t.Fatal("unexpected destination or authorization")
		}
		var body string
		switch r.URL.Path {
		case "/repos/owner/repo":
			body = `{"default_branch":"main"}`
		case "/repos/owner/repo/git/trees/main":
			body = fmt.Sprintf(`{"tree":[{"path":"main.tf","type":"blob","sha":%q,"size":%d}]}`, sha, len(code))
		case "/repos/owner/repo/git/blobs/" + sha:
			body = fmt.Sprintf(`{"encoding":"base64","content":%q}`, base64.StdEncoding.EncodeToString([]byte(code)))
		default:
			t.Fatalf("unexpected request %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})
	p, err := importRepository(context.Background(), "https://github.com/owner/repo", transport)
	if err != nil || len(p.Resources) != 1 || requests != 3 {
		t.Fatalf("unexpected import: %+v, %v, requests=%d", p, err, requests)
	}
}

func TestImportRejectsFailedResponses(t *testing.T) {
	for _, status := range []int{302, 403, 404, 500} {
		transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("private detail")), Header: http.Header{}}, nil
		})
		if _, err := importRepository(context.Background(), "https://github.com/owner/repo", transport); err == nil || strings.Contains(err.Error(), "private detail") {
			t.Fatal("expected sanitized rejection")
		}
	}
}

func TestInputEndpoints(t *testing.T) {
	var upload bytes.Buffer
	writer := multipart.NewWriter(&upload)
	part, err := writer.CreateFormFile("files", "demo.tf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(part, `resource "aws_s3_bucket" "demo" {}`); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		body, contentType string
		status            int
	}{
		{`{"code":"resource \"aws_s3_bucket\" \"demo\" {}"}`, "application/json", 200},
		{`{"files":[{"name":"main.tf","code":""}]}`, "application/json", 200},
		{upload.String(), writer.FormDataContentType(), 200},
		{`{"code":"x","repository":"https://github.com/o/r"}`, "application/json", 400},
		{`{"code":"invalid {"}`, "application/json", 400},
	} {
		req := httptest.NewRequest("POST", "/api/parse", strings.NewReader(tc.body))
		req.Host = "localhost"
		req.Header.Set("Content-Type", tc.contentType)
		rec := httptest.NewRecorder()
		NewHandler().ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Fatalf("got %d: %s", rec.Code, rec.Body)
		}
	}
}
