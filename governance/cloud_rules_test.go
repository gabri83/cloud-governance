package governance

import (
	"encoding/json"
	"strings"
	"testing"
)

func cloudProject(t *testing.T, code, provider string) (*Project, Policy) {
	t.Helper()
	p, err := Parse([]File{{Name: "main.tf", Code: code}})
	if err != nil {
		t.Fatal(err)
	}
	policy := Policy{Required: []string{"Owner", "Environment"}, Allowed: map[string][]string{"Environment": {"dev", "prod"}}}
	if err := ConfigureProvider(p, provider, policy); err != nil {
		t.Fatal(err)
	}
	return p, policy
}

func onlyRule(findings []Finding, id string) []Finding {
	var out []Finding
	for _, f := range findings {
		if f.Rule == id {
			out = append(out, f)
		}
	}
	return out
}

func TestCloudRuleChecksAndFixes(t *testing.T) {
	for _, tc := range []struct {
		id, bad, good string
		remaining     int
	}{
		{"AZURE-TAGS", `resource "azurerm_resource_group" "r" {}`, `resource "azurerm_resource_group" "r" { tags={Owner="team",Environment="dev"} }`, 2},
		{"AZURE-STORAGE", `resource "azurerm_storage_account" "r" {
https_traffic_only_enabled=false
min_tls_version="TLS1_0"
allow_nested_items_to_be_public=true
}`, `resource "azurerm_storage_account" "r" { allow_nested_items_to_be_public=false }`, 0},
		{"AZURE-BLOB-PUBLIC", `resource "azurerm_storage_container" "r" {container_access_type="blob"}`, `resource "azurerm_storage_container" "r" {}`, 0},
		{"AZURE-NSG-OPEN", `resource "azurerm_network_security_rule" "r" {
direction="Inbound"
access="Allow"
protocol="Tcp"
source_address_prefix="Internet"
destination_port_range="20-24"
}`, `resource "azurerm_network_security_rule" "r" {
direction="Inbound"
access="Allow"
protocol="Tcp"
source_address_prefix="10.0.0.0/8"
destination_port_range="22"
}`, 1},
		{"AZURE-SQL-PUBLIC", `resource "azurerm_mssql_server" "r" {}`, `resource "azurerm_mssql_server" "r" { public_network_access_enabled=false }`, 0},
		{"AZURE-SQL-ENCRYPTION", `resource "azurerm_mssql_database" "r" { transparent_data_encryption_enabled=false }`, `resource "azurerm_mssql_database" "r" {}`, 0},
		{"GCP-LABELS", `resource "google_compute_disk" "r" {}`, `resource "google_compute_disk" "r" { labels={owner="team",environment="dev"} }`, 2},
		{"GCP-STORAGE", `resource "google_storage_bucket" "r" {}`, `resource "google_storage_bucket" "r" {
public_access_prevention="enforced"
uniform_bucket_level_access=true
}`, 0},
		{"GCP-FIREWALL-OPEN", `resource "google_compute_firewall" "r" {
allow { protocol="tcp" }
}`, `resource "google_compute_firewall" "r" {
source_ranges=["0.0.0.0/0"]
allow {
protocol="tcp"
ports=["443"]
}
}`, 1},
		{"GCP-SQL-PUBLIC", `resource "google_sql_database_instance" "r" {
settings {tier="db-f1-micro"}
}`, `resource "google_sql_database_instance" "r" {
settings {
ip_configuration {ipv4_enabled=false}
}
}`, 0},
		{"GCP-IAM", `resource "google_storage_bucket_iam_member" "r" {
member="allUsers"
role="roles/storage.objectViewer"
}`, `resource "google_storage_bucket_iam_member" "r" {
member="serviceAccount:reader@example.iam.gserviceaccount.com"
role="roles/storage.objectViewer"
}`, 1},
		{"GCP-EXTERNAL-IP", `resource "google_compute_instance" "r" {
network_interface {
access_config {}
}
}`, `resource "google_compute_instance" "r" {
network_interface {}
}`, 0},
	} {
		t.Run(tc.id, func(t *testing.T) {
			p, policy := cloudProject(t, tc.bad, "auto")
			before := onlyRule(Check(p, policy), tc.id)
			if len(before) == 0 {
				t.Fatal("unsafe fixture not detected")
			}
			good, _ := cloudProject(t, tc.good, "auto")
			if got := onlyRule(Check(good, policy), tc.id); len(got) != 0 {
				t.Fatalf("safe fixture flagged: %+v", got)
			}
			fixed, err := GenerateFixes(p, policy)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(onlyRule(fixed.Remaining, tc.id)); got != tc.remaining {
				t.Fatalf("remaining %d, want %d", got, tc.remaining)
			}
			for _, f := range onlyRule(fixed.Findings, tc.id) {
				if f.Resolved != (tc.remaining == 0) {
					t.Fatalf("incorrect resolution: %+v", f)
				}
			}
		})
	}
}

func TestAutoAndExplicitProviderCoverage(t *testing.T) {
	code := `resource "aws_ebs_volume" "aws" {encrypted=false}
resource "azurerm_storage_container" "azure" {container_access_type="blob"}
resource "google_storage_bucket" "google" {}
resource "digitalocean_droplet" "unsupported" {}
`
	p, policy := cloudProject(t, code, "auto")
	findings := Check(p, policy)
	for _, rule := range []string{"EBS-ENCRYPTION", "AZURE-BLOB-PUBLIC", "GCP-STORAGE"} {
		if len(onlyRule(findings, rule)) == 0 {
			t.Fatal("missing auto-detected rules", rule)
		}
	}
	summary := Summarize(p, findings)
	if summary.Assessed != 3 || len(summary.Unassessed) != 1 || summary.Coverage != "partial" {
		t.Fatalf("%+v", summary)
	}
	if err := ConfigureProvider(p, "azure", policy); err != nil {
		t.Fatal(err)
	}
	findings = Check(p, policy)
	if len(findings) != 1 || findings[0].Rule != "AZURE-BLOB-PUBLIC" {
		t.Fatalf("provider selection not respected: %+v", findings)
	}
	fixed, err := GenerateFixes(p, policy)
	if err != nil {
		t.Fatal(err)
	}
	if fixed.AfterSummary.Assessed != 1 || fixed.AfterSummary.SelectedProvider != "azure" || len(fixed.Remaining) != 0 {
		t.Fatalf("fix recheck lost provider scope: %+v", fixed)
	}
	if !strings.Contains(fixed.Files[0].Code, "encrypted=false") && !strings.Contains(fixed.Files[0].Code, "encrypted = false") {
		t.Fatal("changed a resource outside selected provider")
	}
}

func TestUnsupportedSourceHasNoPassingScore(t *testing.T) {
	p, policy := cloudProject(t, `resource "google_cloud_run_v2_service" "uncovered" {}`, "auto")
	s := Summarize(p, Check(p, policy))
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if s.Coverage != "not_assessed" || !strings.Contains(string(data), `"score":null`) || !strings.Contains(string(data), `"tagCompliance":null`) {
		t.Fatalf("%s", data)
	}
}

func TestGoogleDefaultLabelsAndAliases(t *testing.T) {
	p, policy := cloudProject(t, `provider "google" {
alias="production"
default_labels={owner="platform",environment="prod"}
}
resource "google_compute_disk" "disk" {provider=google.production}
`, "google")
	if got := onlyRule(Check(p, policy), "GCP-LABELS"); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	other, err := Parse([]File{{"child/main.tf", `resource "google_compute_disk" "disk" {provider=google.production}`}, p.Files[0]})
	if err != nil {
		t.Fatal(err)
	}
	if err := ConfigureProvider(other, "auto", policy); err != nil {
		t.Fatal(err)
	}
	if len(onlyRule(Check(other, policy), "GCP-LABELS")) != 2 {
		t.Fatal("provider defaults crossed module boundary")
	}
	policy.Required = []string{"Owner", "owner"}
	if err := ConfigureProvider(p, "google", policy); err == nil {
		t.Fatal("accepted colliding Google label keys")
	}
	if err := ConfigureProvider(p, "invalid", policy); err == nil {
		t.Fatal("accepted unknown provider")
	}
}

func TestCloudNetworkEdges(t *testing.T) {
	for _, tc := range []struct {
		code, rule string
		want       int
	}{
		{`resource "azurerm_network_security_group" "r" {
security_rule {
direction="Inbound"
access="Allow"
protocol="Tcp"
source_address_prefixes=["::/0"]
destination_port_ranges=["3389"]
}
}`, "AZURE-NSG-OPEN", 1},
		{`resource "azurerm_network_security_rule" "r" {
direction="Outbound"
access="Allow"
source_address_prefix="*"
destination_port_range="*"
}`, "AZURE-NSG-OPEN", 0},
		{`resource "google_compute_firewall" "r" {
source_ranges=[]
allow {protocol="all"}
}`, "GCP-FIREWALL-OPEN", 1},
		{`resource "google_compute_firewall" "r" {
disabled=true
allow {protocol="all"}
}`, "GCP-FIREWALL-OPEN", 0},
		{`resource "google_compute_firewall" "r" {
source_ranges=var.allowed
allow {
protocol="tcp"
ports=["3389"]
}
}`, "GCP-FIREWALL-OPEN", 1},
		{`resource "azurerm_network_security_group" "r" {
dynamic "security_rule" {
for_each=var.rules
content {}
}
}`, "AZURE-NSG-OPEN", 1},
		{`resource "google_compute_firewall" "r" {
dynamic "allow" {
for_each=var.rules
content {protocol=allow.value}
}
}`, "GCP-FIREWALL-OPEN", 1},
	} {
		p, policy := cloudProject(t, tc.code, "auto")
		if got := len(onlyRule(Check(p, policy), tc.rule)); got != tc.want {
			t.Fatalf("%s: got %d want %d", tc.code, got, tc.want)
		}
	}
}

func TestGoogleIAMRemovesOnlyPublicPrincipals(t *testing.T) {
	p, policy := cloudProject(t, `resource "google_project_iam_binding" "r" {
role="roles/viewer"
members=["allUsers","serviceAccount:reader@example.iam.gserviceaccount.com"]
}`, "google")
	result, err := GenerateFixes(p, policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyRule(result.Remaining, "GCP-IAM")) != 0 || !strings.Contains(result.Files[0].Code, "serviceAccount:reader@") || strings.Contains(result.Files[0].Code, `"allUsers"`) {
		t.Fatal("incorrect principal fix", result.Files)
	}
}
