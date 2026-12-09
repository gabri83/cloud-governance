package governance

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProviderHTTPSelectionAndRecheck(t *testing.T) {
	code := `resource "azurerm_storage_container" "blob" {container_access_type="blob"}
resource "aws_ebs_volume" "disk" {encrypted=false}
`
	body, _ := json.Marshal(Input{Code: code, Provider: "azure"})
	req := httptest.NewRequest("POST", "/api/analyze", strings.NewReader(string(body)))
	req.Host = "localhost"
	rec := httptest.NewRecorder()
	NewHandler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("%d: %s", rec.Code, rec.Body)
	}
	var result FixResult
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].Rule != "AZURE-BLOB-PUBLIC" || result.AfterSummary.SelectedProvider != "azure" || result.AfterSummary.Assessed != 1 {
		t.Fatalf("%+v", result)
	}
}

func TestProviderWorkflowScope(t *testing.T) {
	workflow, err := GenerateWorkflow(WorkflowInput{Provider: "google"})
	if err != nil || !strings.Contains(workflow, "-provider google") {
		t.Fatalf("%v %s", err, workflow)
	}
	if _, err := GenerateWorkflow(WorkflowInput{Provider: "google; echo injected"}); err == nil {
		t.Fatal("accepted invalid provider")
	}
}

func TestCloudSQLPreservesPrivateServiceConnect(t *testing.T) {
	p, policy := cloudProject(t, `resource "google_sql_database_instance" "sql" {
settings {
ip_configuration {
ipv4_enabled=true
psc_config {psc_enabled=true}
}
}
}`, "google")
	result, err := GenerateFixes(p, policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyRule(result.Remaining, "GCP-SQL-PUBLIC")) != 0 || strings.Contains(result.Files[0].Code, "private_network") {
		t.Fatal("PSC was replaced with a conflicting network", result.Files)
	}
}

func TestCloudSamples(t *testing.T) {
	for _, name := range []string{"azure-clean", "azure-messy", "google-clean", "google-messy"} {
		t.Run(name, func(t *testing.T) {
			code, err := web.ReadFile("samples/" + name + "/main.tf")
			if err != nil {
				t.Fatal(err)
			}
			p, err := Parse([]File{{"main.tf", string(code)}})
			if err != nil {
				t.Fatal(err)
			}
			policy, err := LoadPolicy("")
			if err != nil {
				t.Fatal(err)
			}
			if err := ConfigureProvider(p, "auto", policy); err != nil {
				t.Fatal(err)
			}
			result, err := GenerateFixes(p, policy)
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasSuffix(name, "clean") && (len(result.Findings) != 0 || result.Summary.Score != 100 || result.Summary.Coverage != "assessed") {
				t.Fatalf("%+v", result.Summary)
			}
			if strings.HasSuffix(name, "messy") && result.Summary.Severity["critical"] == 0 {
				t.Fatal("unsafe sample has no critical findings")
			}
		})
	}
}
