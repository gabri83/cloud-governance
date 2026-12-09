package governance

import "testing"

func TestSecurityRules(t *testing.T) {
	tests := []struct {
		name, code string
		rule       Rule
		count      int
	}{
		{"missing public block", `resource "aws_s3_bucket" "x" {}`, S3PublicRule, 1},
		{"public ACL", `resource "aws_s3_bucket_acl" "x" { acl = "public-read" }`, S3PublicRule, 1},
		{"private ACL", `resource "aws_s3_bucket_acl" "x" { acl = "private" }`, S3PublicRule, 0},
		{"blocked", `resource "aws_s3_bucket" "x" {}
resource "aws_s3_bucket_public_access_block" "x" {
bucket = aws_s3_bucket.x.id
block_public_acls = true
block_public_policy = true
ignore_public_acls = true
restrict_public_buckets = true
}`, S3PublicRule, 0},
		{"disabled block", `resource "aws_s3_bucket_public_access_block" "x" {
block_public_acls = false
block_public_policy = true
ignore_public_acls = true
restrict_public_buckets = true
}`, S3PublicRule, 1},
		{"public policy", `resource "aws_s3_bucket_policy" "x" {
policy = jsonencode({Statement=[{Effect="Allow",Principal="*",Action="s3:GetObject",Resource="arn:aws:s3:::example/*"}]})
}`, S3PublicRule, 1},
		{"open ssh", `resource "aws_security_group" "x" {
ingress {
protocol = "tcp"
from_port = 22
to_port = 22
cidr_blocks = ["0.0.0.0/0"]
}
}`, OpenIngressRule, 1},
		{"rdp", `resource "aws_security_group_rule" "x" {
type = "ingress"
protocol = "tcp"
from_port = 3389
to_port = 3389
cidr_blocks = ["0.0.0.0/0"]
}`, OpenIngressRule, 1},
		{"all ports", `resource "aws_vpc_security_group_ingress_rule" "x" {
ip_protocol = "-1"
cidr_ipv4 = "0.0.0.0/0"
}`, OpenIngressRule, 1},
		{"private ssh", `resource "aws_security_group" "x" {
ingress {
protocol = "tcp"
from_port = 22
to_port = 22
cidr_blocks = ["10.0.0.0/8"]
}
}`, OpenIngressRule, 0},
		{"https", `resource "aws_security_group" "x" {
ingress {
protocol = "tcp"
from_port = 443
to_port = 443
cidr_blocks = ["0.0.0.0/0"]
}
}`, OpenIngressRule, 0},
		{"egress", `resource "aws_security_group_rule" "x" {
type = "egress"
protocol = "-1"
cidr_blocks = ["0.0.0.0/0"]
}`, OpenIngressRule, 0},
		{"unencrypted s3", `resource "aws_s3_bucket" "x" {}`, S3EncryptionRule, 1},
		{"encrypted s3", `resource "aws_s3_bucket" "x" {}
resource "aws_s3_bucket_server_side_encryption_configuration" "x" {
bucket = aws_s3_bucket.x.id
rule {
apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
}
}`, S3EncryptionRule, 0},
		{"unencrypted ebs", `resource "aws_ebs_volume" "x" { encrypted = false }`, EBSEncryptionRule, 1},
		{"encrypted ebs", `resource "aws_ebs_volume" "x" { encrypted = true }`, EBSEncryptionRule, 0},
		{"inline ebs", `resource "aws_instance" "x" {
root_block_device { encrypted = false }
}`, EBSEncryptionRule, 1},
		{"unencrypted rds", `resource "aws_db_instance" "x" {}`, RDSEncryptionRule, 1},
		{"encrypted rds", `resource "aws_db_instance" "x" { storage_encrypted = true }`, RDSEncryptionRule, 0},
		{"public rds", `resource "aws_db_instance" "x" { publicly_accessible = true }`, RDSPublicRule, 1},
		{"private rds", `resource "aws_db_instance" "x" { publicly_accessible = false }`, RDSPublicRule, 0},
		{"iam action", `resource "aws_iam_policy" "x" {
policy = jsonencode({Statement=[{Effect="Allow",Action="*",Resource="arn:aws:s3:::example"}]})
}`, IAMWildcardRule, 1},
		{"iam resource", `resource "aws_iam_policy" "x" {
policy = "{\"Statement\":[{\"Action\":[\"s3:GetObject\"],\"Resource\":[\"*\"]}]}"
}`, IAMWildcardRule, 1},
		{"iam scoped", `resource "aws_iam_policy" "x" {
policy = jsonencode({Statement=[{Action=["s3:GetObject"],Resource=["arn:aws:s3:::example/*"]}]})
}`, IAMWildcardRule, 0},
		{"dynamic iam", `resource "aws_iam_policy" "x" { policy = data.aws_iam_policy_document.x.json }`, IAMWildcardRule, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, policy := testProject(t, tc.code)
			c := &Context{p, policy}
			var got []Finding
			for i := range p.Resources {
				got = append(got, tc.rule.Check(c, &p.Resources[i])...)
			}
			if len(got) != tc.count {
				t.Fatalf("got %+v", got)
			}
			for _, f := range got {
				if f.Severity == "" || f.Message == "" || f.Line < 1 {
					t.Fatal("missing finding metadata")
				}
			}
		})
	}
}

func TestSecretsRule(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		count      int
	}{
		{"provider", `provider "aws" { access_key = "AKIAFAKEDEMO123456789" }`, 1},
		{"password", `resource "aws_db_instance" "x" { password = "fake-demo-password" }`, 1},
		{"variable default", `variable "database_password" { default = "fake-demo-password" }`, 1},
		{"nested", `locals { config = { api_key = "fake-only" } }`, 1},
		{"reference", `resource "aws_db_instance" "x" { password = var.password }`, 0},
		{"sensitive input", `variable "database_password" {
type = string
sensitive = true
}`, 0},
		{"ordinary", `locals { name = "example" }`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, policy := testProject(t, tc.code)
			got := checkSecrets(&Context{p, policy})
			if len(got) != tc.count {
				t.Fatalf("got %+v", got)
			}
		})
	}
}
