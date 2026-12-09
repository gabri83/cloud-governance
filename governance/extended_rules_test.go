package governance

import (
	"strings"
	"testing"
)

func TestIAMPolicyDocument(t *testing.T) {
	p, policy := testProject(t, `data "aws_iam_policy_document" "wide" {
statement {
actions = ["*"]
resources = ["*"]
}
}`)
	findings := Check(p, policy)
	if len(findings) != 2 || findings[0].Rule != "IAM-WILDCARD" {
		t.Fatalf("%+v", findings)
	}
	result, err := GenerateFixes(p, policy)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result.Files[0].Code, "list(string)") {
		t.Fatal("missing configurable least privilege fix")
	}
}

func TestS3PublicGroupGrant(t *testing.T) {
	p, policy := testProject(t, `resource "aws_s3_bucket_acl" "public" {
bucket = "demo"
access_control_policy {
owner { id = "fake-owner" }
grant {
permission = "READ"
grantee {
type = "Group"
uri = "http://acs.amazonaws.com/groups/global/AllUsers"
}
}
}
}`)
	findings := Check(p, policy)
	if len(findings) != 1 || findings[0].Severity != "critical" {
		t.Fatalf("%+v", findings)
	}
	result, err := GenerateFixes(p, policy)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(result.Files[0].Code, "AllUsers") || !strings.Contains(result.Files[0].Code, "CanonicalUser") || len(result.Remaining) != 0 {
		t.Fatal("public grant was not removed")
	}
}

func TestS3FixesPreserveProviderAlias(t *testing.T) {
	p, policy := testProject(t, `provider "aws" { alias = "other" }
resource "aws_s3_bucket" "logs" { provider = aws.other }`)
	result, err := GenerateFixes(p, policy)
	if err != nil {
		t.Fatal(err)
	}

	if strings.Count(result.Files[0].Code, "aws.other") != 3 {
		t.Fatal("related resources did not preserve provider alias")
	}
}

func TestCrossFileEncryptionCorrection(t *testing.T) {
	p, err := Parse([]File{
		{"bucket.tf", `resource "aws_s3_bucket" "logs" {}`},
		{"encryption.tf", `resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
bucket = aws_s3_bucket.logs.id
rule {
apply_server_side_encryption_by_default { sse_algorithm = "invalid" }
}
}`},
	})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := LoadPolicy("")
	if err != nil {
		t.Fatal(err)
	}
	result, err := GenerateFixes(p, policy)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result.Files[1].Code, `"AES256"`) {
		t.Fatal("wrong file was edited")
	}
	for _, f := range result.Remaining {
		if f.Rule == "S3-ENCRYPTION" {
			t.Fatal("encryption correction did not resolve finding")
		}
	}
}
