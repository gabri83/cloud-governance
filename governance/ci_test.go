package governance

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestWorkflowGeneration(t *testing.T) {
	source, err := GenerateWorkflow(WorkflowInput{Ref: strings.Repeat("a", 40), Policy: "required_tags: [Team]\n"})
	if err != nil {
		t.Fatal(err)
	}
	var workflow map[string]interface{}
	if err := yaml.Unmarshal([]byte(source), &workflow); err != nil {
		t.Fatal(err)
	}
	if _, exists := workflow["on"].(map[string]interface{})["pull_request"]; !exists {
		t.Fatal("workflow must run on every pull request")
	}
	for _, required := range []string{"contents: read", "persist-credentials: false", "-check", "terraform-source", "-policy"} {
		if !strings.Contains(source, required) {
			t.Errorf("missing %s", required)
		}
	}
	for _, forbidden := range []string{"pull_request_target", "GITHUB_TOKEN", "terraform apply", "terraform init"} {
		if strings.Contains(source, forbidden) {
			t.Errorf("unsafe workflow: %s", forbidden)
		}
	}
	for _, ref := range []string{"main\nrun: evil", "../main", "${{ secrets.TOKEN }}", "--upload"} {
		if _, err := GenerateWorkflow(WorkflowInput{Ref: ref}); err == nil {
			t.Errorf("accepted %q", ref)
		}
	}
}

func TestReadDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".terraform"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".terraform", "invalid.tf"), []byte("not HCL !"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`resource "aws_ebs_volume" "x" { encrypted = true }`), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := ReadDirectory(dir)
	if err != nil || len(p.Resources) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
	if err := os.Symlink(filepath.Join(dir, "main.tf"), filepath.Join(dir, "link.tf")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDirectory(dir); err == nil {
		t.Fatal("must not silently skip Terraform symlinks")
	}
}
