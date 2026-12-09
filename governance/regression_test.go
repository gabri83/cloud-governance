package governance

import (
	"strings"
	"testing"
)

func TestBroadCIDRVariantsAndUDP(t *testing.T) {
	for _, cidr := range []string{"0.0.0.0/0", "1.2.3.4/0", "::/0", "0:0:0:0:0:0:0:0/0"} {
		p, policy := testProject(t, `resource "aws_security_group_rule" "wide" {
type = "ingress"
protocol = "udp"
from_port = 0
to_port = 65535
cidr_blocks = ["`+cidr+`"]
}`)
		got := checkIngress(&Context{p, policy}, &p.Resources[0])
		if len(got) != 1 {
			t.Errorf("missed broad CIDR %s", cidr)
		}
	}
}

func TestSecretInPartiallyDynamicObject(t *testing.T) {
	p, policy := testProject(t, `locals {
config = { password = "fake-only", endpoint = var.endpoint }
}`)
	if got := checkSecrets(&Context{p, policy}); len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	result, err := GenerateFixes(p, policy)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(result.Files[0].Code, "fake-only") || len(result.Remaining) != 0 {
		t.Fatal("partial object secret was retained")
	}
}

func TestSecretARNIsNotCredential(t *testing.T) {
	p, policy := testProject(t, `locals { secret_arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:demo" }`)
	if got := checkSecrets(&Context{p, policy}); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestConflictingTagAndSecretFixesRequireManualReview(t *testing.T) {
	p, policy := testProject(t, `resource "aws_ebs_volume" "x" {
encrypted = true
tags = { api_key = "fake-key-only" }
}`)
	result, err := GenerateFixes(p, policy)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range result.Findings {
		if strings.Contains(f.Manual, "overlaps") {
			found = true
			if len(f.Edits) != 0 {
				t.Fatal("conflict was automatically applied")
			}
		}
	}
	if !found {
		t.Fatal("conflicting fixes were not identified")
	}
}

func TestInputRejectsDuplicateResourcesAndControls(t *testing.T) {
	if _, err := Parse([]File{{"main.tf", `resource "aws_s3_bucket" "x" {}
resource "aws_s3_bucket" "x" {}`}}); err == nil {
		t.Fatal("accepted duplicate AWS resources")
	}
	if _, err := Parse([]File{{"bad\x1b.tf", ""}}); err == nil {
		t.Fatal("accepted terminal control character")
	}
}
