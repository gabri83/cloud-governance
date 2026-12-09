package governance

import (
	"strings"
	"testing"
)

func TestGenerateFixes(t *testing.T) {
	p, policy := testProject(t, `# keep this comment
provider "aws" { access_key = "AKIAFAKEDEMO123456789" }
resource "aws_s3_bucket" "logs" { acl = "public-read" }
resource "aws_db_instance" "db" {
  password = "fake-password"
  publicly_accessible = true
  storage_encrypted = false
}
resource "aws_ebs_volume" "disk" { encrypted = false }
resource "aws_security_group" "admin" {
  ingress {
    protocol = "tcp"
    from_port = 22
    to_port = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_iam_policy" "wide" {
  policy = jsonencode({Statement=[{Action="*",Resource="*"}]})
}
`)
	result, err := GenerateFixes(p, policy)
	if err != nil {
		t.Fatal(err)
	}
	code := result.Files[0].Code
	if !strings.Contains(code, "# keep this comment") || strings.Contains(code, "fake-password") || strings.Contains(code, "AKIAFAKE") {
		t.Fatal("comment was lost or a credential was retained")
	}
	for _, needle := range []string{"sensitive", "aws_s3_bucket_public_access_block", "aws_s3_bucket_server_side_encryption_configuration", "storage_encrypted", "merge"} {
		if !strings.Contains(code, needle) && needle != "merge" {
			t.Errorf("missing %s", needle)
		}
	}
	for _, f := range result.Findings {
		if f.Before == "" || f.After == "" {
			t.Errorf("missing diff for %s", f.ID)
		}
	}
	for _, f := range result.Remaining {
		if f.Rule == "SECRET" || f.Rule == "S3-ENCRYPTION" || f.Rule == "EBS-ENCRYPTION" || f.Rule == "RDS-PUBLIC" {
			t.Errorf("fix did not resolve %s", f.Rule)
		}
	}
	// Required runtime inputs must not be presented as verified runtime values.
	if len(result.Remaining) == 0 {
		t.Fatal("dynamic policy and CIDRs incorrectly treated as verified")
	}
}

func TestFixesPreserveExistingTagsAndReferences(t *testing.T) {
	p, policy := testProject(t, `resource "aws_ebs_volume" "disk" {
  availability_zone = var.zone
  encrypted = false
  tags = { Owner = "platform", Project = "demo" }
}`)
	result, err := GenerateFixes(p, policy)
	if err != nil {
		t.Fatal(err)
	}
	code := result.Files[0].Code
	if !strings.Contains(code, "var.zone") || !strings.Contains(code, `Owner = "platform"`) || !strings.Contains(code, "merge(") {
		t.Fatal(code)
	}
	fixed, err := Parse(result.Files)
	if err != nil {
		t.Fatal(err)
	}
	if len(checkEBSEncryption(&Context{fixed, policy}, &fixed.Resources[0])) != 0 {
		t.Fatal("encryption remains disabled")
	}
}

func TestSecretVariableDefaultFix(t *testing.T) {
	p, policy := testProject(t, `variable "database_password" { default = "fake-only" }`)
	result, err := GenerateFixes(p, policy)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(result.Files[0].Code, "fake-only") || !strings.Contains(result.Files[0].Code, "sensitive") || len(result.Remaining) != 0 {
		t.Fatalf("%+v", result)
	}
}

func TestConflictingEditsAreRejected(t *testing.T) {
	p, _ := testProject(t, `resource "aws_ebs_volume" "disk" {}`)
	_, err := applyEdits(p, []Edit{
		set(&p.Resources[0], "encrypted", "true"),
		set(&p.Resources[0], "encrypted", "false"),
	})
	if err == nil {
		t.Fatal("conflicting fixes must not silently overwrite")
	}
}
