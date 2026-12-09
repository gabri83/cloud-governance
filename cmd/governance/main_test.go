package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIExitCodes(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		code int
	}{
		{"clean", []string{"-check", filepath.Join("..", "..", "governance", "samples", "clean")}, 0},
		{"tags only", []string{"-check", filepath.Join("..", "..", "governance", "samples", "missing-tags")}, 0},
		{"critical", []string{"-check", filepath.Join("..", "..", "governance", "samples", "messy")}, 1},
		{"missing input", []string{"-check", "does-not-exist"}, 2},
		{"public bind", []string{"-listen", "0.0.0.0:8080"}, 2},
		{"workflow", []string{"-workflow"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errors bytes.Buffer
			if code := run(tc.args, &out, &errors); code != tc.code {
				t.Fatalf("got %d: %s", code, &errors)
			}

			if strings.Contains(out.String(), "fake-demo-password") || strings.Contains(out.String(), "AKIAFAKE") {
				t.Fatal("CLI disclosed credential source")
			}
		})
	}
}

func TestJSONFindings(t *testing.T) {
	var out, errors bytes.Buffer
	if code := run([]string{"-check", "../../governance/samples/messy", "-json"}, &out, &errors); code != 1 {
		t.Fatalf("%d: %s", code, &errors)
	}
	var result map[string]interface{}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result["summary"] == nil || result["findings"] == nil {
		t.Fatal("missing JSON result fields")
	}
	if strings.Contains(out.String(), "fake-demo-password") || strings.Contains(out.String(), "AKIAFAKE") {
		t.Fatal("JSON disclosed source")
	}
}

func TestCLIProviderAndCoverage(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`resource "digitalocean_droplet" "unsupported" {}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errors bytes.Buffer
	if code := run([]string{"-check", dir, "-json"}, &out, &errors); code != 2 {
		t.Fatalf("unassessed input exited %d: %s", code, &errors)
	}
	if !strings.Contains(out.String(), `"score":null`) {
		t.Fatal(out.String())
	}
	out.Reset()
	if code := run([]string{"-check", "../../governance/samples/google-clean", "-provider", "google"}, &out, &errors); code != 0 {
		t.Fatalf("%d: %s", code, &errors)
	}
	if !strings.Contains(out.String(), "score 100/100") {
		t.Fatal(out.String())
	}
	if code := run([]string{"-provider", "unknown", "-workflow"}, &out, &errors); code != 2 {
		t.Fatal("accepted invalid scope")
	}
}
