package governance

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type PullRequestInput struct {
	Source     Input  `json:"source"`
	Repository string `json:"repository"`
}

type PullRequestResult struct {
	URL    string `json:"url"`
	Branch string `json:"branch"`
	Before int    `json:"before"`
	After  int    `json:"after"`
}

type gitObject struct {
	SHA string `json:"sha"`
}

func createPullRequest(ctx context.Context, input PullRequestInput, transport http.RoundTripper) (*PullRequestResult, error) {
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		return nil, fmt.Errorf("set GITHUB_TOKEN in the server environment and restart the app to enable pull requests")
	}
	repo, err := repositoryName(input.Repository)
	if err != nil {
		return nil, err
	}
	request := &http.Request{}
	request = request.WithContext(ctx)
	p, err := inputProject(request, input.Source)
	if err != nil {
		return nil, err
	}
	result, err := GenerateFixes(p, p.Policy)
	if err != nil {
		return nil, err
	}
	if result.Summary.Assessed == 0 {
		return nil, fmt.Errorf("no cloud resources are assessed in this provider scope; download source-only fixes instead")
	}
	for _, f := range result.Remaining {
		if f.Rule == "SECRET" {
			return nil, fmt.Errorf("unresolved hardcoded credentials remain; resolve overlapping fixes before committing any source")
		}
	}
	changed := []File{}
	for i, f := range result.Files {
		if f.Code != p.Files[i].Code {
			changed = append(changed, f)
		}
	}
	if len(changed) == 0 {
		return nil, fmt.Errorf("no automatic or configurable fixes are available to commit")
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	call := func(method, endpoint string, body interface{}, out interface{}) error {
		var data []byte
		if body != nil {
			data, err = json.Marshal(body)
			if err != nil {
				return fmt.Errorf("cannot encode GitHub request")
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, "https://api.github.com/repos/"+repo+endpoint, bytes.NewReader(data))
		if err != nil {
			return fmt.Errorf("cannot construct GitHub request")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("Content-Type", "application/json")
		response, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("GitHub request failed; check connectivity (a write may have succeeded)")
		}
		defer response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return fmt.Errorf("GitHub returned status %d; check repository access, Contents/Pull requests permissions and API limits", response.StatusCode)
		}
		data, err = io.ReadAll(io.LimitReader(response.Body, MaxTotalBytes+1))
		if err != nil || len(data) > MaxTotalBytes {
			return fmt.Errorf("GitHub response exceeds limits or could not be read")
		}
		if out != nil && json.Unmarshal(data, out) != nil {
			return fmt.Errorf("GitHub returned invalid data")
		}
		return nil
	}
	var meta struct {
		Branch string `json:"default_branch"`
	}
	if err := call("GET", "", nil, &meta); err != nil {
		return nil, err
	}
	if meta.Branch == "" {
		return nil, fmt.Errorf("target repository must have an existing default branch")
	}
	var ref struct {
		Object gitObject `json:"object"`
	}
	if err := call("GET", "/git/ref/heads/"+url.PathEscape(meta.Branch), nil, &ref); err != nil {
		return nil, err
	}
	if !validSHA(ref.Object.SHA) {
		return nil, fmt.Errorf("GitHub returned an invalid base revision")
	}
	var base struct {
		Tree gitObject `json:"tree"`
	}
	if err := call("GET", "/git/commits/"+ref.Object.SHA, nil, &base); err != nil {
		return nil, err
	}
	if !validSHA(base.Tree.SHA) {
		return nil, fmt.Errorf("GitHub returned an invalid base tree")
	}
	var tree struct {
		Truncated bool `json:"truncated"`
		Tree      []struct {
			Path string
			SHA  string
			Mode string
			Type string
		} `json:"tree"`
	}
	if err := call("GET", "/git/trees/"+base.Tree.SHA+"?recursive=1", nil, &tree); err != nil {
		return nil, err
	}
	if tree.Truncated {
		return nil, fmt.Errorf("target repository tree is too large to safely verify")
	}
	originals := map[string]string{}
	for _, file := range p.Files {
		originals[file.Name] = file.Code
	}
	for _, entry := range tree.Tree {
		expected, exists := originals[entry.Path]
		if !exists {
			continue
		}
		if entry.Type != "blob" || entry.Mode != "100644" && entry.Mode != "100755" || !validSHA(entry.SHA) {
			return nil, fmt.Errorf("target path is not a regular file; refusing to overwrite it")
		}
		var blob struct {
			Encoding string
			Content  string
		}
		if err := call("GET", "/git/blobs/"+entry.SHA, nil, &blob); err != nil {
			return nil, err
		}
		source, err := base64.StdEncoding.DecodeString(blob.Content)
		if err != nil || blob.Encoding != "base64" {
			return nil, fmt.Errorf("cannot verify original target file")
		}
		if string(source) != expected {
			return nil, fmt.Errorf("target Terraform differs from the scanned source; reimport the repository before opening a PR")
		}
	}
	entries := []map[string]string{}
	for _, f := range changed {
		entries = append(entries, map[string]string{"path": f.Name, "mode": "100644", "type": "blob", "content": f.Code})
	}
	var newTree gitObject
	if err := call("POST", "/git/trees", map[string]interface{}{"base_tree": base.Tree.SHA, "tree": entries}, &newTree); err != nil {
		return nil, err
	}
	if !validSHA(newTree.SHA) {
		return nil, fmt.Errorf("GitHub returned an invalid new tree")
	}
	var commit gitObject
	if err := call("POST", "/git/commits", map[string]interface{}{"message": "Fix Terraform governance findings", "tree": newTree.SHA, "parents": []string{ref.Object.SHA}}, &commit); err != nil {
		return nil, err
	}
	if !validSHA(commit.SHA) {
		return nil, fmt.Errorf("GitHub returned an invalid commit")
	}
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return nil, fmt.Errorf("cannot generate a unique branch name")
	}
	branch := "governance/fixes-" + hex.EncodeToString(random)
	if err := call("POST", "/git/refs", map[string]string{"ref": "refs/heads/" + branch, "sha": commit.SHA}, nil); err != nil {
		return nil, err
	}
	var pr struct {
		URL string `json:"html_url"`
	}
	if err := call("POST", "/pulls", map[string]interface{}{"title": "Fix Terraform governance findings", "head": branch, "base": meta.Branch, "body": pullRequestBody(result), "draft": true}, &pr); err != nil {
		return nil, fmt.Errorf("branch %s was created, but the PR could not be confirmed: %w", branch, err)
	}
	u, parseErr := url.Parse(pr.URL)
	if parseErr != nil || u.Scheme != "https" || u.Host != "github.com" || !strings.HasPrefix(u.Path, "/"+repo+"/pull/") {
		return nil, fmt.Errorf("branch %s was created, but GitHub returned an invalid PR URL", branch)
	}
	return &PullRequestResult{URL: pr.URL, Branch: branch, Before: result.Summary.Score, After: result.AfterSummary.Score}, nil
}

func validSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

func pullRequestBody(result *FixResult) string {
	var body strings.Builder
	fmt.Fprintf(&body, "## Cloud Governance Checker\n\nGovernance score: **%d/100 → %d/100** (static analysis only).\n\n", result.Summary.Score, result.AfterSummary.Score)
	fmt.Fprintf(&body, "Provider scope: `%s`. %d of %d resource declarations assessed; %d not assessed. The score covers assessed resources only.\n\n", result.Summary.SelectedProvider, result.Summary.Assessed, result.Summary.Resources, len(result.Summary.Unassessed))
	body.WriteString("## Findings addressed\n\n")
	for _, f := range result.Findings {
		if len(f.Edits) == 0 {
			continue
		}
		state := "fixed"
		if !f.Resolved {
			state = "configurable proposal — requires review"
		}
		fmt.Fprintf(&body, "- `%s` `%s` `%s`: %s (%s)\n", markdownCode(f.File), markdownCode(f.Resource), f.Rule, f.Message, state)
	}
	body.WriteString("\n## Review before deployment\n\nGenerated input variables intentionally have no defaults. Supply approved tags, CIDRs and least-privilege policies. Review `terraform plan`; encryption can require replacement or snapshot migration. Rotate real exposed credentials. No Terraform was executed.\n")
	fmt.Fprintf(&body, "\n%d findings remain unverified or need manual remediation:\n", len(result.Remaining))
	for _, f := range result.Remaining {
		fmt.Fprintf(&body, "- `%s` `%s` `%s`: %s\n", markdownCode(f.File), markdownCode(f.Resource), f.Rule, f.Message)
	}
	return body.String()
}

func markdownCode(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "`", "'"), "\n", " ")
}
