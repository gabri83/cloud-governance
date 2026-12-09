package governance

import (
	"strings"
	"testing"
)

func testProject(t *testing.T, code string) (*Project, Policy) {
	t.Helper()
	p, err := Parse([]File{{"main.tf", code}})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := LoadPolicy("")
	if err != nil {
		t.Fatal(err)
	}
	return p, policy
}

func TestTaggingRule(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		count      int
	}{
		{"missing", `resource "aws_s3_bucket" "x" {}`, 4},
		{"valid", `resource "aws_s3_bucket" "x" {
tags = { Owner="team", Environment="dev", CostCentre="42", Project="test" }
}`, 0},
		{"invalid", `resource "aws_s3_bucket" "x" {
tags = { Owner="", Environment="test", CostCentre="42", Project="test" }
}`, 2},
		{"inherited", `provider "aws" {
default_tags { tags = { Owner="team", Environment="prod", CostCentre="42", Project="test" } }
}
resource "aws_s3_bucket" "x" {}`, 0},
		{"override", `provider "aws" {
default_tags { tags = { Owner="team", Environment="prod", CostCentre="42", Project="test" } }
}
resource "aws_s3_bucket" "x" { tags = { Environment="invalid" } }`, 1},
		{"dynamic", `resource "aws_s3_bucket" "x" { tags = var.tags }`, 4},
		{"untaggable", `resource "aws_s3_bucket_public_access_block" "x" {}`, 0},
		{"alias not inherited", `provider "aws" {
alias = "other"
default_tags { tags = { Owner="team", Environment="prod", CostCentre="42", Project="test" } }
}
resource "aws_s3_bucket" "x" {}`, 4},
		{"alias inherited", `provider "aws" {
alias = "other"
default_tags { tags = { Owner="team", Environment="prod", CostCentre="42", Project="test" } }
}
resource "aws_s3_bucket" "x" { provider = aws.other }`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, policy := testProject(t, tc.code)
			got := checkTags(&Context{p, policy}, &p.Resources[0])
			if len(got) != tc.count {
				t.Fatalf("got %+v", got)
			}
			if tc.name == "dynamic" && !strings.Contains(got[0].Manual, "dynamic") {
				t.Fatal("dynamic values treated as known")
			}
		})
	}
}

func TestPolicyValidation(t *testing.T) {
	for _, source := range []string{
		"unknown: value", "required_tags: []", "required_tags: [Owner, Owner]",
		"required_tags: [Owner]\nallowed_values:\n  Owner: []",
		"required_tags: [Owner]\n---\nrequired_tags: [Project]",
	} {
		if _, err := LoadPolicy(source); err == nil {
			t.Errorf("accepted %q", source)
		}
	}
	policy, err := LoadPolicy("required_tags: [Team]\nallowed_values:\n  Team: [platform]")
	if err != nil || policy.Required[0] != "Team" {
		t.Fatal("custom policy not loaded")
	}
}
