package governance

import (
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func ReadDirectory(root string) (*Project, error) {
	var files []File
	total := 0
	err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("cannot read Terraform source directory")
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".terraform", "node_modules", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".tf") {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("Terraform symlinks are not supported; provide regular .tf files")
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("Terraform input must be a regular file")
		}
		if len(files) >= MaxFiles {
			return fmt.Errorf("Terraform source exceeds the file count limit")
		}
		f, err := os.Open(name)
		if err != nil {
			return fmt.Errorf("cannot open Terraform source file")
		}
		data, readErr := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
		closeErr := f.Close()
		if readErr != nil || closeErr != nil {
			return fmt.Errorf("cannot read Terraform source file")
		}
		total += len(data)
		if len(data) > MaxFileBytes || total > MaxTotalBytes {
			return fmt.Errorf("Terraform source exceeds input size limits")
		}
		relative, err := filepath.Rel(root, name)
		if err != nil {
			return fmt.Errorf("cannot determine Terraform source path")
		}
		files = append(files, File{filepath.ToSlash(relative), string(data)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return Parse(files)
}

type WorkflowInput struct {
	Provider   string `json:"provider"`
	Repository string `json:"repository"`
	Ref        string `json:"ref"`
	Policy     string `json:"policy"`
}

func GenerateWorkflow(input WorkflowInput) (string, error) {
	if err := ValidateProvider(input.Provider); err != nil {
		return "", err
	}
	if input.Provider == "" {
		input.Provider = "auto"
	}
	if input.Repository == "" {
		input.Repository = "gabri83/cloud-governance"
	}
	if input.Ref == "" {
		input.Ref = "main"
	}
	repo, err := repositoryName("https://github.com/" + input.Repository)
	if err != nil {
		return "", err
	}
	if len(input.Ref) > 200 || strings.Contains(input.Ref, "..") || strings.HasPrefix(input.Ref, "-") {
		return "", fmt.Errorf("invalid checker revision")
	}
	for _, c := range input.Ref {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/._-", c)) {
			return "", fmt.Errorf("invalid checker revision")
		}
	}
	if _, err := LoadPolicy(input.Policy); err != nil {
		return "", err
	}
	if input.Policy == "" {
		input.Policy = DefaultPolicyYAML
	}
	return fmt.Sprintf(`# Publish the checker at the repository/ref below before installing this workflow.
# Pin the checker ref to a reviewed commit SHA for reproducible checks.
name: Cloud governance
on:
  pull_request:
permissions:
  contents: read
jobs:
  governance:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
        with:
          path: terraform-source
          persist-credentials: false
      - uses: actions/checkout@v4
        with:
          repository: %q
          ref: %q
          path: governance-checker
          persist-credentials: false
      - uses: actions/setup-go@v5
        with:
          go-version-file: governance-checker/go.mod
          cache-dependency-path: governance-checker/go.sum
      - name: Load tagging policy
        env:
          GOVERNANCE_POLICY: %s
        run: printf '%%s' "$GOVERNANCE_POLICY" | base64 --decode > "$RUNNER_TEMP/governance-policy.yml"
      - name: Fail on critical governance findings
        working-directory: governance-checker
        run: go run ./cmd/governance -check "$GITHUB_WORKSPACE/terraform-source" -provider %s -policy "$RUNNER_TEMP/governance-policy.yml"
`, repo, input.Ref, base64.StdEncoding.EncodeToString([]byte(input.Policy)), input.Provider), nil
}
