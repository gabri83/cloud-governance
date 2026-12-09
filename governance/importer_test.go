package governance

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testImporter(t *testing.T, operation terraformCommand) *terraformerService {
	t.Helper()
	return &terraformerService{workdir: t.TempDir(), providerInfo: map[string]TerraformerProviderInfo{}, jobs: map[string]*TerraformerJob{}, run: func(ctx context.Context, dir string, args []string, capture bool) ([]byte, error) {
		if capture {
			switch strings.Join(args, " ") {
			case "import --help":
				return []byte("Available Commands:\n  aws Import AWS\n  google Import Google\n  plan Import planned state\n\nFlags:\n"), nil
			case "import aws list":
				return []byte("ebs\ns3\nvpc\n"), nil
			case "import aws --help":
				return []byte("--regions strings\n--profile string\n--token string\n--path-output string\n"), nil
			default:
				return nil, fmt.Errorf("unexpected discovery command")
			}
		}
		return operation(ctx, dir, args, capture)
	}}
}

func awaitImport(t *testing.T, s *terraformerService, id string) *TerraformerJob {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		job, err := s.snapshot(id)
		if err != nil {
			t.Fatal(err)
		}
		if job.Status != "running" {
			return job
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("import job did not finish")
	return nil
}

func outputPath(args []string) string {
	for _, arg := range args {
		if strings.HasPrefix(arg, "--path-output=") {
			return strings.TrimPrefix(arg, "--path-output=")
		}
	}
	return ""
}

func TestImporterDiscoveryAndArguments(t *testing.T) {
	s := testImporter(t, nil)
	catalog, err := s.capabilities(context.Background())
	if err != nil || len(catalog.Providers) != 2 {
		t.Fatalf("%+v %v", catalog, err)
	}
	info, err := s.provider(context.Background(), "aws")
	if err != nil || strings.Join(info.Options, ",") != "profile,regions" {
		t.Fatalf("%+v %v", info, err)
	}
	input := TerraformerRequest{Operation: "import", Provider: "aws", Resources: []string{"s3"}, Options: map[string]string{"regions": "eu-west-1", "profile": "demo"}, Filters: []string{"Type=s3;Name=id;Value=test"}}
	args, err := s.validate(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(args, " "), "--profile=demo") || !strings.Contains(strings.Join(args, " "), "--connect=true") {
		t.Fatal(args)
	}
	for _, mutate := range []func(*TerraformerRequest){
		func(r *TerraformerRequest) { r.Provider = "../aws" },
		func(r *TerraformerRequest) { r.Resources = []string{"s3;echo secret"} },
		func(r *TerraformerRequest) { r.Options = map[string]string{"token": "never-accept-credentials"} },
		func(r *TerraformerRequest) { r.Options = map[string]string{"path-output": "/tmp/elsewhere"} },
		func(r *TerraformerRequest) { r.Options = map[string]string{"regions": "us-east-1\n--verbose"} },
		func(r *TerraformerRequest) { r.Operation = "apply" },
	} {
		copy := input
		mutate(&copy)
		if _, err := s.validate(context.Background(), copy); err == nil {
			t.Fatal("accepted unsafe request", copy)
		}
	}
}

func TestImporterDownloadScanAndOwnedPlan(t *testing.T) {
	var generatedPlan []byte
	s := testImporter(t, func(ctx context.Context, dir string, args []string, capture bool) ([]byte, error) {
		output := outputPath(args)
		if len(args) > 1 && args[1] == "plan" {
			plan, err := os.ReadFile(args[2])
			if err != nil {
				return nil, err
			}
			var data struct {
				Options struct{ PathOutput, PathPattern, State, Bucket string }
			}
			if err = json.Unmarshal(plan, &data); err != nil {
				return nil, err
			}
			if data.Options.State != "local" || data.Options.Bucket != "" || !strings.HasPrefix(data.Options.PathOutput, filepath.Dir(args[2])+string(os.PathSeparator)) {
				return nil, fmt.Errorf("plan paths were not constrained")
			}
			output = data.Options.PathOutput
		}
		if output == "" {
			return nil, fmt.Errorf("no controlled output directory")
		}
		if err := os.MkdirAll(filepath.Join(output, "aws", "s3"), 0700); err != nil {
			return nil, err
		}
		if args[0] == "plan" {
			generatedPlan = []byte(`{"Version":"test","Provider":"aws","Options":{"PathOutput":"/untrusted","PathPattern":"/elsewhere","State":"bucket","Bucket":"not-allowed"}}`)
			return nil, os.WriteFile(filepath.Join(output, "aws", "s3", "plan.json"), generatedPlan, 0600)
		}
		return nil, os.WriteFile(filepath.Join(output, "aws", "s3", "main.tf"), []byte(`resource "aws_s3_bucket" "demo" {}`), 0600)
	})
	input := TerraformerRequest{Operation: "plan", Provider: "aws", Resources: []string{"s3"}}
	job, err := s.start(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	job = awaitImport(t, s, job.ID)
	if job.Status != "succeeded" || !job.CanImportPlan {
		t.Fatalf("%+v", job)
	}
	handler := newHandler(s)
	req := httptest.NewRequest("POST", "/api/terraformer/jobs/"+job.ID+"/import", nil)
	req.Host = "localhost"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 202 {
		t.Fatalf("%d: %s", rec.Code, rec.Body)
	}
	var next TerraformerJob
	if err := json.Unmarshal(rec.Body.Bytes(), &next); err != nil {
		t.Fatal(err)
	}
	job = awaitImport(t, s, next.ID)
	if job.Status != "succeeded" || job.Operation != "import-plan" {
		t.Fatalf("%+v", job)
	}
	data, err := importArchive(job)
	if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(archive.File) != 1 || archive.File[0].Name != "aws/s3/main.tf" {
		t.Fatalf("invalid archive %v", err)
	}
	req = httptest.NewRequest("GET", "/api/terraformer/jobs/"+job.ID+"/source", nil)
	req.Host = "localhost"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "aws_s3_bucket") {
		t.Fatalf("%d: %s", rec.Code, rec.Body)
	}
}

func TestImporterCancellationAndHiddenDiagnostics(t *testing.T) {
	s := testImporter(t, func(ctx context.Context, _ string, _ []string, _ bool) ([]byte, error) {
		<-ctx.Done()
		return []byte("secret raw diagnostics"), fmt.Errorf("secret raw diagnostics")
	})
	input := TerraformerRequest{Operation: "import", Provider: "aws", Resources: []string{"s3"}}
	job, err := s.start(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.start(context.Background(), input, nil); err == nil {
		t.Fatal("allowed concurrent import")
	}
	job.cancel()
	job = awaitImport(t, s, job.ID)
	data, _ := json.Marshal(job)
	if job.Status != "cancelled" || bytes.Contains(data, []byte("secret raw")) {
		t.Fatalf("%s", data)
	}
}

func TestImporterRejectsSensitiveAndUnsafeArtifacts(t *testing.T) {
	root := t.TempDir()
	t.Setenv("GITHUB_TOKEN", "test-environment-token-not-real")
	file := filepath.Join(root, "main.tf")
	if err := os.WriteFile(file, []byte(`password="test-environment-token-not-real"`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readImportArtifacts(root, true); err == nil {
		t.Fatal("exported server token")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "outside"), file); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readImportArtifacts(root, true); err == nil {
		t.Fatal("accepted output symlink")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(maxImportFileBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, _, err := readImportArtifacts(root, false); err == nil {
		t.Fatal("accepted oversized output")
	}
}

func TestImporterHTTPRejectsCredentialsAndUnknownPlan(t *testing.T) {
	handler := newHandler(testImporter(t, nil))
	for _, body := range []string{
		`{"operation":"import","provider":"aws","resources":["s3"],"token":"never-submit"}`,
		`{"operation":"import","provider":"aws","resources":["s3"]} {}`,
	} {
		req := httptest.NewRequest("POST", "/api/terraformer/jobs", strings.NewReader(body))
		req.Host = "localhost"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != 400 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}

	}
	req := httptest.NewRequest("POST", "/api/terraformer/jobs/00000000000000000000000000000000/import", nil)
	req.Host = "localhost"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatal("accepted a non-server plan")
	}
}

func TestImporterWithholdsEncodedCredentials(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "test-not-real\ncredential")
	encoded, _ := json.Marshal(os.Getenv("GITHUB_TOKEN"))
	if !containsServerCredential(encoded) {
		t.Fatal("did not detect JSON-escaped server token")
	}
}

func TestGoogleImportCatalogAndRequiredProject(t *testing.T) {
	s := testImporter(t, nil)
	base := s.run
	s.run = func(ctx context.Context, dir string, args []string, capture bool) ([]byte, error) {
		if len(args) > 2 && args[1] == "google" {
			if !capture {
				t.Fatal("catalog discovery attempted a cloud operation")
			}
			if args[2] == "--help" {
				return []byte("--projects strings\n--regions strings\n"), nil
			}
			if strings.Join(args, " ") != "import google list --projects=governance-resource-catalog" {
				t.Fatalf("invalid Google catalog command: %v", args)
			}
			return []byte("storage\n"), nil
		}
		return base(ctx, dir, args, capture)
	}
	info, err := s.provider(context.Background(), "google")
	if err != nil || len(info.RequiredOptions) != 1 || info.RequiredOptions[0] != "projects" {
		t.Fatalf("%+v %v", info, err)
	}
	input := TerraformerRequest{Operation: "import", Provider: "google", Resources: []string{"storage"}}
	if _, err := s.validate(context.Background(), input); err == nil {
		t.Fatal("allowed Google import without required project")
	}
	input.Options = map[string]string{"projects": "governance-demo"}
	if _, err := s.validate(context.Background(), input); err != nil {
		t.Fatal(err)
	}
}
