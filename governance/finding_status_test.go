package governance

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResolvedStatusesSurviveFormatting(t *testing.T) {
	p, policy := testProject(t, `resource "aws_security_group" "admin" {
ingress {
protocol = "tcp"
from_port = 22
to_port = 22
cidr_blocks = ["0.0.0.0/0"]
}
}
resource "aws_ebs_volume" "disk" { encrypted = false }
resource "aws_db_instance" "db" { publicly_accessible = true }
resource "aws_iam_policy" "access" {
  policy = jsonencode({ Statement = [{ Action = "*", Resource = "*" }] })
}
data "aws_iam_policy_document" "access" {
  statement {
    actions = ["*"]
    resources = ["*"]
  }
}
`)
	result, err := GenerateFixes(p, policy)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range result.Findings {
		if f.Signature == "" || seen[f.Signature] {
			t.Fatal("missing or duplicate stable signature")
		}
		seen[f.Signature] = true
		switch f.Rule {
		case "TAG001", "SG-OPEN", "IAM-WILDCARD":
			if f.Resolved {
				t.Fatalf("dynamic input incorrectly marked resolved: %+v", f)
			}
			if f.AppliedLine < 1 {
				t.Fatalf("no fixed-source location for %s", f.Rule)
			}
		case "EBS-ENCRYPTION", "RDS-PUBLIC", "RDS-ENCRYPTION":
			if !f.Resolved {
				t.Fatalf("verified correction not resolved: %+v", f)
			}
		}
	}
}

func TestApplyFixesReturnsMatchingArchiveAndSummary(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/apply-fixes", strings.NewReader(`{"code":"resource \"aws_ebs_volume\" \"disk\" { encrypted = false }"}`))
	req.Host = "localhost"
	rec := httptest.NewRecorder()
	NewHandler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("%d: %s", rec.Code, rec.Body)
	}
	var payload struct {
		Result  FixResult `json:"result"`
		Archive []byte    `json:"archive"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	p, err := Parse(payload.Result.Files)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := LoadPolicy("")
	if err != nil {
		t.Fatal(err)
	}
	if payload.Result.AfterSummary.Score != Summarize(p, Check(p, policy)).Score || len(payload.Archive) == 0 {
		t.Fatal("applied summary does not match fixed source")
	}
	archive, err := zip.NewReader(bytes.NewReader(payload.Archive), int64(len(payload.Archive)))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range payload.Result.Files {
		matched := false
		for _, entry := range archive.File {
			if entry.Name != file.Name {
				continue
			}
			reader, err := entry.Open()
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(reader)
			reader.Close()
			if err != nil || string(data) != file.Code {
				t.Fatal("download does not match rechecked source")
			}
			matched = true
		}
		if !matched {
			t.Fatalf("%s missing from download", file.Name)
		}
	}
	resolved := 0
	for _, f := range payload.Result.Findings {
		if f.Resolved {
			resolved++
		}
	}
	if resolved != 1 {
		t.Fatalf("got %d resolved, want only the encryption correction", resolved)
	}
}
