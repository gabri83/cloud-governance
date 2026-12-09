package governance

import (
	"archive/zip"
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strings"
)

//go:embed web/* samples/*/*.tf
var web embed.FS

type Input struct {
	Provider   string `json:"provider"`
	Files      []File `json:"files"`
	Code       string `json:"code"`
	Repository string `json:"repository"`
	Policy     string `json:"policy"`
}

func readInput(w http.ResponseWriter, r *http.Request) (*Project, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 2*MaxTotalBytes)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err := r.ParseMultipartForm(MaxTotalBytes); err != nil {
			return nil, fmt.Errorf("invalid upload or upload exceeds size limit")
		}
		defer r.MultipartForm.RemoveAll()
		var files []File
		for _, headers := range r.MultipartForm.File {
			for _, header := range headers {
				if len(files) >= MaxFiles {
					return nil, fmt.Errorf("too many uploaded files")
				}
				f, err := header.Open()
				if err != nil {
					return nil, fmt.Errorf("cannot read uploaded file")
				}
				code, readErr := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
				closeErr := f.Close()
				if readErr != nil || closeErr != nil {
					return nil, fmt.Errorf("cannot read uploaded file")
				}
				files = append(files, File{header.Filename, string(code)})
			}
		}
		return inputProject(r, Input{Files: files, Policy: r.FormValue("policy"), Provider: r.FormValue("provider")})
	}
	var input Input
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil {
		return nil, fmt.Errorf("invalid input JSON")
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF {
		return nil, fmt.Errorf("provide a single JSON request")
	}
	modes := 0
	if input.Repository != "" {
		modes++
	}
	if input.Code != "" {
		modes++
	}
	if len(input.Files) > 0 {
		modes++
	}
	if modes != 1 {
		return nil, fmt.Errorf("provide exactly one of files, code, or repository")
	}
	return inputProject(r, input)
}

func inputProject(r *http.Request, input Input) (*Project, error) {
	if err := ValidateProvider(input.Provider); err != nil {
		return nil, err
	}
	policy, err := LoadPolicy(input.Policy)
	if err != nil {
		return nil, err
	}
	var p *Project
	if input.Repository != "" {
		p, err = ImportPublicRepository(r.Context(), input.Repository)
	} else {
		if input.Code != "" {
			input.Files = []File{{"main.tf", input.Code}}
		}
		p, err = Parse(input.Files)
	}
	if err != nil {
		return nil, err
	}
	if err := ConfigureProvider(p, input.Provider, policy); err != nil {
		return nil, err
	}
	return p, nil
}

func NewHandler() http.Handler {
	return newHandler(newTerraformerService())
}

func newHandler(importer *terraformerService) http.Handler {
	mux := http.NewServeMux()
	importer.register(mux)
	mux.HandleFunc("/api/workflow", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST required", 405)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 131072)
		var input WorkflowInput
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil {
			http.Error(w, "invalid workflow input", 400)
			return
		}
		var extra interface{}
		if decoder.Decode(&extra) != io.EOF {
			http.Error(w, "provide one JSON request", 400)
			return
		}
		text, err := GenerateWorkflow(input)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Header().Set("Content-Type", "application/yaml")
		w.Header().Set("Content-Disposition", `attachment; filename="cloud-governance.yml"`)
		io.WriteString(w, text)
	})
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"githubConfigured": os.Getenv("GITHUB_TOKEN") != ""})
	})
	mux.HandleFunc("/api/pull-request", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST required", 405)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2*MaxTotalBytes)
		var input PullRequestInput
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		if d.Decode(&input) != nil {
			http.Error(w, "invalid pull request input", 400)
			return
		}
		var extra interface{}
		if d.Decode(&extra) != io.EOF {
			http.Error(w, "provide one JSON request", 400)
			return
		}
		result, err := createPullRequest(r.Context(), input, http.DefaultTransport)
		if err != nil {
			http.Error(w, err.Error(), 422)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(result)
	})
	mux.HandleFunc("/api/samples/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/api/samples/")
		if name != "clean" && name != "missing-tags" && name != "messy" && name != "azure-clean" && name != "azure-messy" && name != "google-clean" && name != "google-messy" {
			http.NotFound(w, r)
			return
		}
		code, err := web.ReadFile("samples/" + name + "/main.tf")
		if err != nil {
			http.Error(w, "sample unavailable", 500)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write(code)
	})
	mux.HandleFunc("/api/parse", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", 405)
			return
		}
		p, err := readInput(w, r)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(p); err != nil {
			return
		}
	})
	for _, route := range []string{"/api/analyze", "/api/fixes", "/api/apply-fixes"} {
		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" {
				http.Error(w, "POST required", 405)
				return
			}
			p, err := readInput(w, r)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			result, err := GenerateFixes(p, p.Policy)
			if err != nil {
				http.Error(w, err.Error(), 422)
				return
			}
			if r.URL.Path == "/api/fixes" || r.URL.Path == "/api/apply-fixes" {
				data, err := FixedArchive(result)
				if err != nil {
					http.Error(w, "cannot create fixes archive", 500)
					return
				}
				if r.URL.Path == "/api/apply-fixes" {
					w.Header().Set("Content-Type", "application/json")
					json.NewEncoder(w).Encode(struct {
						Result  *FixResult `json:"result"`
						Archive []byte     `json:"archive"`
					}{result, data})
					return
				}
				w.Header().Set("Content-Type", "application/zip")
				w.Header().Set("Content-Disposition", `attachment; filename="governance-fixes.zip"`)
				w.Write(data)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(result)
		})
	}
	static, err := fs.Sub(web, "web")
	if err != nil {
		panic("embedded governance UI is missing")
	}
	mux.Handle("/", http.FileServer(http.FS(static)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			http.Error(w, "local host required", 403)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host && origin != "https://"+r.Host {
				http.Error(w, "same-origin request required", 403)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func FixedArchive(result *FixResult) ([]byte, error) {
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	for _, f := range result.Files {
		if !validFilename(f.Name) {
			return nil, fmt.Errorf("unsafe archive path")
		}
		entry, err := writer.Create(f.Name)
		if err != nil {
			return nil, err
		}
		if _, err := io.WriteString(entry, f.Code); err != nil {
			return nil, err
		}
	}
	entry, err := writer.Create("GOVERNANCE-REVIEW.txt")
	if err != nil {
		return nil, err
	}
	var notes strings.Builder
	notes.WriteString("Review terraform plan before applying. No Terraform was executed.\nGenerated variables have no defaults: provide approved values externally.\nEncryption changes may replace resources. Rotate any real exposed credentials.\n\n")
	for _, f := range result.Findings {
		if f.Manual != "" {
			fmt.Fprintf(&notes, "%s %s: %s\n", f.File, f.Rule, f.Manual)
		}
	}
	fmt.Fprintf(&notes, "\n%d findings remain unverified or require manual changes.\n", len(result.Remaining))
	if _, err := io.WriteString(entry, notes.String()); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
