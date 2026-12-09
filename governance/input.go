// Package governance analyzes Terraform syntax without executing Terraform.
package governance

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

const (
	MaxFiles      = 100
	MaxFileBytes  = 1 << 20
	MaxTotalBytes = 4 << 20
	MaxResources  = 1000
	MaxAttributes = 10000
)

type File struct {
	Name string `json:"name"`
	Code string `json:"code"`
}

type Resource struct {
	File  string           `json:"file"`
	Type  string           `json:"type"`
	Name  string           `json:"name"`
	Line  int              `json:"line"`
	Block *hclsyntax.Block `json:"-"`
}

type Project struct {
	Provider  string                     `json:"provider"`
	Files     []File                     `json:"files"`
	Resources []Resource                 `json:"resources"`
	Bodies    map[string]*hclsyntax.Body `json:"-"`
	Policy    Policy                     `json:"-"`
}

func Parse(files []File) (*Project, error) {
	if len(files) == 0 || len(files) > MaxFiles {
		return nil, fmt.Errorf("provide between 1 and %d Terraform files", MaxFiles)
	}
	p := &Project{Files: append([]File(nil), files...), Resources: []Resource{}, Bodies: map[string]*hclsyntax.Body{}}
	sort.Slice(p.Files, func(i, j int) bool { return p.Files[i].Name < p.Files[j].Name })
	total := 0
	attributes := 0
	seen := map[string]bool{}
	for _, file := range p.Files {
		if !validFilename(file.Name) {
			return nil, fmt.Errorf("file names must be relative .tf paths without traversal")
		}
		if _, exists := p.Bodies[file.Name]; exists {
			return nil, fmt.Errorf("duplicate Terraform file name")
		}
		total += len(file.Code)
		if len(file.Code) > MaxFileBytes || total > MaxTotalBytes {
			return nil, fmt.Errorf("Terraform input exceeds the file or project size limit")
		}
		parsed, diags := hclsyntax.ParseConfig([]byte(file.Code), file.Name, hcl.InitialPos)
		if diags.HasErrors() {
			for _, d := range diags {
				if d.Severity == hcl.DiagError {
					line := 1
					if d.Subject != nil {
						line = d.Subject.Start.Line
					}
					// Parser detail can contain source literals, including secrets.
					return nil, fmt.Errorf("invalid HCL in %s at line %d", file.Name, line)
				}
			}
		}
		body := parsed.Body.(*hclsyntax.Body)
		hclsyntax.VisitAll(body, func(node hclsyntax.Node) hcl.Diagnostics {
			if _, ok := node.(*hclsyntax.Attribute); ok {
				attributes++
			}
			return nil
		})
		if attributes > MaxAttributes {
			return nil, fmt.Errorf("Terraform source exceeds the syntax complexity limit; split the project")
		}
		p.Bodies[file.Name] = body
		for _, b := range body.Blocks {
			if b.Type != "resource" {
				continue
			}
			if len(b.Labels) != 2 {
				return nil, fmt.Errorf("resource blocks require type and name in %s", file.Name)
			}
			{
				key := path.Dir(file.Name) + ":" + strings.Join(b.Labels, ".")
				if seen[key] {
					return nil, fmt.Errorf("duplicate resource address in the same Terraform directory")
				}
				seen[key] = true
				if len(p.Resources) >= MaxResources {
					return nil, fmt.Errorf("Terraform source exceeds the resource limit; split the project")
				}
				p.Resources = append(p.Resources, Resource{file.Name, b.Labels[0], b.Labels[1], b.TypeRange.Start.Line, b})
			}
		}
	}
	return p, nil
}

func validFilename(name string) bool {
	for _, c := range name {
		if c < 32 || c == 127 {
			return false
		}
	}
	return name != "" && !strings.HasPrefix(name, "/") && !strings.HasPrefix(name, "../") &&
		!strings.ContainsAny(name, ":\\\x00\r\n") && path.Clean(name) == name && strings.HasSuffix(name, ".tf")
}

func repositoryName(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("use a public https://github.com/owner/repository URL")
	}
	parts := strings.Split(strings.TrimSuffix(u.Path, "/"), "/")
	if len(parts) != 3 || parts[0] != "" {
		return "", fmt.Errorf("use a repository root URL")
	}
	parts[2] = strings.TrimSuffix(parts[2], ".git")
	for _, part := range parts[1:] {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("invalid GitHub repository name")
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
				return "", fmt.Errorf("invalid GitHub repository name")
			}
		}
	}
	return strings.Join(parts[1:], "/"), nil
}

func ImportPublicRepository(ctx context.Context, raw string) (*Project, error) {
	return importRepository(ctx, raw, http.DefaultTransport)
}

func importRepository(ctx context.Context, raw string, transport http.RoundTripper) (*Project, error) {
	repo, err := repositoryName(raw)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(endpoint string, target interface{}) error {
		req, err := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/repos/"+repo+endpoint, nil)
		if err != nil {
			return fmt.Errorf("cannot construct GitHub request")
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		res, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("GitHub request failed; check connectivity and try again")
		}
		defer res.Body.Close()
		if res.StatusCode >= 300 && res.StatusCode < 400 {
			return fmt.Errorf("GitHub repository moved; use its current canonical github.com URL")
		}
		if res.StatusCode != 200 {
			return fmt.Errorf("GitHub returned status %d; repository must be public and API limits must allow access", res.StatusCode)
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, MaxTotalBytes+1))
		if err != nil || len(data) > MaxTotalBytes {
			return fmt.Errorf("GitHub response exceeds limits or could not be read")
		}
		if json.Unmarshal(data, target) != nil {
			return fmt.Errorf("GitHub returned invalid data")
		}
		return nil
	}
	var meta struct {
		Branch string `json:"default_branch"`
	}
	if err := get("", &meta); err != nil {
		return nil, err
	}
	if meta.Branch == "" {
		return nil, fmt.Errorf("repository has no default branch")
	}
	var tree struct {
		Truncated bool `json:"truncated"`
		Tree      []struct {
			Path string
			Type string
			SHA  string
			Size int
		} `json:"tree"`
	}
	if err := get("/git/trees/"+url.PathEscape(meta.Branch)+"?recursive=1", &tree); err != nil {
		return nil, err
	}
	if tree.Truncated {
		return nil, fmt.Errorf("repository tree is too large; upload selected files instead")
	}
	var files []File
	total := 0
	for _, entry := range tree.Tree {
		if entry.Type != "blob" || !strings.HasSuffix(entry.Path, ".tf") {
			continue
		}
		if !validFilename(entry.Path) || len(files) >= MaxFiles || entry.Size < 0 || entry.Size > MaxFileBytes || total+entry.Size > MaxTotalBytes {
			return nil, fmt.Errorf("repository Terraform files exceed input limits")
		}
		if len(entry.SHA) != 40 && len(entry.SHA) != 64 {
			return nil, fmt.Errorf("invalid GitHub blob identifier")
		}
		for _, c := range entry.SHA {
			if !strings.ContainsRune("0123456789abcdef", c) {
				return nil, fmt.Errorf("invalid GitHub blob identifier")
			}
		}
		var blob struct {
			Encoding string
			Content  string
		}
		if err := get("/git/blobs/"+entry.SHA, &blob); err != nil {
			return nil, err
		}
		if blob.Encoding != "base64" {
			return nil, fmt.Errorf("unsupported GitHub file encoding")
		}
		code, err := base64.StdEncoding.DecodeString(blob.Content)
		if err != nil {
			return nil, fmt.Errorf("invalid GitHub file content")
		}
		total += len(code)
		if len(code) > MaxFileBytes || total > MaxTotalBytes {
			return nil, fmt.Errorf("repository Terraform files exceed input limits")
		}
		files = append(files, File{entry.Path, string(code)})
	}
	return Parse(files)
}
