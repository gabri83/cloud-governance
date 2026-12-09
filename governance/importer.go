package governance

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxImportBytes = 32 << 20
const maxImportFileBytes = 8 << 20
const maxImportFiles = 250

var errImportCredentials = errors.New("Generated output contains a server credential and was withheld. Remove that credential from the imported configuration before retrying.")
var errImportLimit = errors.New("Terraformer output exceeded the limit of 250 files, 8 MiB per file or 32 MiB total. Narrow the selected resources and filters.")
var errImportEmpty = errors.New("Terraformer generated no supported files. Check the selected resources, regions and filters.")
var errImportPlans = errors.New("Multiple import plans were generated. Use a single region and resource grouping per plan operation.")
var errImportCleanup = errors.New("Temporary import files could not be removed. Review local temporary storage before retrying.")

type terraformCommand func(context.Context, string, []string, bool) ([]byte, error)

type TerraformerProvider struct {
	Name string `json:"name"`
}

type TerraformerCapabilities struct {
	Configured bool                  `json:"configured"`
	Message    string                `json:"message"`
	Providers  []TerraformerProvider `json:"providers"`
}

type TerraformerProviderInfo struct {
	RequiredOptions []string `json:"requiredOptions"`
	Resources       []string `json:"resources"`
	Options         []string `json:"options"`
}

type TerraformerRequest struct {
	Operation string            `json:"operation"`
	Provider  string            `json:"provider"`
	Resources []string          `json:"resources"`
	Excludes  []string          `json:"excludes"`
	Filters   []string          `json:"filters"`
	Options   map[string]string `json:"options"`
	Compact   bool              `json:"compact"`
	Connect   *bool             `json:"connect"`
	NoSort    bool              `json:"noSort"`
}

type ImportArtifact struct {
	Name string `json:"name"`
	Size int    `json:"size"`
	data []byte
}

type TerraformerJob struct {
	ID            string           `json:"id"`
	Operation     string           `json:"operation"`
	Provider      string           `json:"provider"`
	Status        string           `json:"status"`
	Message       string           `json:"message"`
	Artifacts     []ImportArtifact `json:"artifacts"`
	CanImportPlan bool             `json:"canImportPlan"`
	created       time.Time
	cancel        context.CancelFunc
	plan          []byte
	request       TerraformerRequest
}

type terraformerService struct {
	mu           sync.Mutex
	discovery    sync.Mutex
	run          terraformCommand
	workdir      string
	message      string
	providers    []TerraformerProvider
	providerInfo map[string]TerraformerProviderInfo
	jobs         map[string]*TerraformerJob
	busy         bool
}

func newTerraformerService() *terraformerService {
	s := &terraformerService{providerInfo: map[string]TerraformerProviderInfo{}, jobs: map[string]*TerraformerJob{}}
	binary := os.Getenv("TERRAFORMER_BIN")
	if binary == "" {
		binary = "terraformer"
	}
	resolved, err := exec.LookPath(binary)
	if err != nil {
		s.message = "Install Terraformer on the server PATH or set TERRAFORMER_BIN, then restart the app."
		return s
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		s.message = "Cannot resolve TERRAFORMER_BIN."
		return s
	}
	s.workdir = os.Getenv("TERRAFORMER_WORKDIR")
	if s.workdir == "" {
		s.workdir, err = os.Getwd()
	} else {
		s.workdir, err = filepath.Abs(s.workdir)
	}
	if err != nil {
		s.message = "Cannot resolve TERRAFORMER_WORKDIR."
		return s
	}
	if info, err := os.Stat(s.workdir); err != nil || !info.IsDir() {
		s.message = "TERRAFORMER_WORKDIR must be an existing, trusted directory with initialized provider plugins."
		return s
	}
	s.run = func(ctx context.Context, dir string, args []string, capture bool) ([]byte, error) {
		cmd := exec.CommandContext(ctx, resolved, args...)
		cmd.Dir = dir
		cmd.Env = os.Environ()
		cmd.Stderr = io.Discard
		cmd.WaitDelay = 2 * time.Second
		configureTerraformerProcess(cmd)
		var output cappedCommandOutput
		if capture {
			cmd.Stdout = &output
		} else {
			cmd.Stdout = io.Discard
		}
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("Terraformer command failed")
		}
		if output.overflow {
			return nil, fmt.Errorf("Terraformer metadata exceeded the output limit")
		}
		return output.Bytes(), nil
	}
	return s
}

type cappedCommandOutput struct {
	bytes.Buffer
	overflow bool
}

func (w *cappedCommandOutput) Write(p []byte) (int, error) {
	size := len(p)
	remaining := (256 << 10) - w.Len()
	if len(p) > remaining {
		w.overflow = true
		p = p[:remaining]
	}
	w.Buffer.Write(p)
	return size, nil
}

func safeCommandName(value string) bool {
	if value == "" || len(value) > 100 {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return value[0] != '-'
}

func (s *terraformerService) capabilities(ctx context.Context) (TerraformerCapabilities, error) {
	s.discovery.Lock()
	defer s.discovery.Unlock()
	if s.run == nil {
		return TerraformerCapabilities{Message: s.message, Providers: []TerraformerProvider{}}, nil
	}
	if s.providers == nil {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		output, err := s.run(ctx, s.workdir, []string{"import", "--help"}, true)
		if err != nil {
			return TerraformerCapabilities{}, fmt.Errorf("cannot discover Terraformer providers; check the configured executable")
		}
		available := false
		for _, line := range strings.Split(string(output), "\n") {
			if strings.TrimSpace(line) == "Available Commands:" {
				available = true
				continue
			}
			if available && strings.TrimSpace(line) == "" {
				break
			}
			fields := strings.Fields(line)
			if available && len(fields) > 1 && safeCommandName(fields[0]) && fields[0] != "plan" && fields[0] != "help" && fields[0] != "no-sort" {
				s.providers = append(s.providers, TerraformerProvider{Name: fields[0]})
			}
		}
		if len(s.providers) == 0 {
			return TerraformerCapabilities{}, fmt.Errorf("the installed Terraformer exposes no supported provider commands")
		}
	}
	return TerraformerCapabilities{Configured: true, Message: "Terraformer is connected. Cloud credentials and initialized provider plugins must be available to the server.", Providers: append([]TerraformerProvider(nil), s.providers...)}, nil
}

var scopeOptions = map[string]bool{
	"regions": true, "region": true, "profile": true, "projects": true, "resource-group": true, "resource_group": true,
	"group": true, "owner": true, "team": true, "targets": true, "vsys": true, "datasets": true, "provider-type": true, "account-id": true,
}

func (s *terraformerService) provider(ctx context.Context, name string) (TerraformerProviderInfo, error) {
	catalog, err := s.capabilities(ctx)
	if err != nil {
		return TerraformerProviderInfo{}, err
	}
	found := false
	for _, p := range catalog.Providers {
		if p.Name == name {
			found = true
		}
	}
	if !found {
		return TerraformerProviderInfo{}, fmt.Errorf("choose a provider supported by the installed Terraformer executable")
	}
	s.discovery.Lock()
	defer s.discovery.Unlock()
	if info, ok := s.providerInfo[name]; ok {
		return info, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	listArgs := []string{"import", name, "list"}
	// Cobra requires a project even for Google's metadata-only list subcommand.
	if name == "google" {
		listArgs = append(listArgs, "--projects=governance-resource-catalog")
	}
	output, err := s.run(ctx, s.workdir, listArgs, true)
	if err != nil {
		return TerraformerProviderInfo{}, fmt.Errorf("cannot list provider resources; check the Terraformer installation")
	}
	info := TerraformerProviderInfo{Resources: []string{}, Options: []string{}}
	for _, line := range strings.Split(string(output), "\n") {
		resource := strings.TrimSpace(line)
		if safeCommandName(resource) {
			info.Resources = append(info.Resources, resource)
		}
	}
	if len(info.Resources) == 0 || len(info.Resources) > 1000 {
		return info, fmt.Errorf("provider did not return a bounded resource catalog")
	}
	output, err = s.run(ctx, s.workdir, []string{"import", name, "--help"}, true)
	if err != nil {
		return info, fmt.Errorf("cannot inspect provider options")
	}
	for name := range scopeOptions {
		for _, field := range strings.Fields(string(output)) {
			if field == "--"+name {
				info.Options = append(info.Options, name)
				break
			}
		}
	}
	sort.Strings(info.Resources)
	sort.Strings(info.Options)
	if name == "google" {
		info.RequiredOptions = []string{"projects"}
	}
	s.providerInfo[name] = info
	return info, nil
}

func validOptionValue(value string, limit int) bool {
	if value == "" || len(value) > limit || strings.HasPrefix(value, "-") {
		return false
	}
	for _, c := range value {
		if c < 32 || c == 127 {
			return false
		}
	}
	return true
}

func (s *terraformerService) validate(ctx context.Context, input TerraformerRequest) ([]string, error) {
	if input.Operation != "import" && input.Operation != "plan" {
		return nil, fmt.Errorf("choose import or plan")
	}
	info, err := s.provider(ctx, input.Provider)
	if err != nil {
		return nil, err
	}
	for _, name := range info.RequiredOptions {
		if strings.TrimSpace(input.Options[name]) == "" {
			return nil, fmt.Errorf("provider scope option %s is required", name)
		}
	}
	if len(input.Resources) == 0 || len(input.Resources) > 50 || len(input.Excludes) > 50 || len(input.Filters) > 10 || len(input.Options) > len(scopeOptions) {
		return nil, fmt.Errorf("select 1-50 resources, at most 50 exclusions and 10 filters, with supported scope options only")
	}
	allowed := map[string]bool{}
	for _, r := range info.Resources {
		allowed[r] = true
	}
	for _, list := range [][]string{input.Resources, input.Excludes} {
		seen := map[string]bool{}
		for _, r := range list {
			if !allowed[r] || seen[r] {
				return nil, fmt.Errorf("unknown or duplicate resource selection")
			}
			seen[r] = true
		}
	}
	args := []string{input.Operation, input.Provider, "--resources=" + strings.Join(input.Resources, ","), "--output=hcl", "--state=local", "--compact=" + strconv.FormatBool(input.Compact), "--no-sort=" + strconv.FormatBool(input.NoSort)}
	connect := true
	if input.Connect != nil {
		connect = *input.Connect
	}
	args = append(args, "--connect="+strconv.FormatBool(connect))
	if len(input.Excludes) > 0 {
		args = append(args, "--excludes="+strings.Join(input.Excludes, ","))
	}
	for _, filter := range input.Filters {
		if !validOptionValue(filter, 1000) {
			return nil, fmt.Errorf("filters must be single-line values of at most 1000 characters")
		}
		args = append(args, "--filter="+filter)
	}
	for _, name := range sortedKeys(input.Options) {
		value := input.Options[name]
		supported := false
		for _, option := range info.Options {
			if option == name {
				supported = true
			}
		}
		if !scopeOptions[name] || !supported {
			return nil, fmt.Errorf("unsupported provider scope option")
		}
		if value == "" {
			continue
		}
		if !validOptionValue(value, 500) {
			return nil, fmt.Errorf("unsupported provider scope option or invalid value")
		}
		args = append(args, "--"+name+"="+value)
	}
	return args, nil
}

func (s *terraformerService) start(ctx context.Context, input TerraformerRequest, plan []byte) (*TerraformerJob, error) {
	args, err := s.validate(ctx, input)
	if err != nil {
		return nil, err
	}
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return nil, fmt.Errorf("cannot allocate an import job")
	}
	id := hex.EncodeToString(token)
	s.mu.Lock()
	if s.busy {
		s.mu.Unlock()
		return nil, fmt.Errorf("a Terraformer operation is already running; wait for it or cancel it")
	}
	for key, job := range s.jobs {
		if time.Since(job.created) > 30*time.Minute {
			delete(s.jobs, key)
		}
	}
	if len(s.jobs) >= 4 {
		oldest := ""
		for key, job := range s.jobs {
			if oldest == "" || job.created.Before(s.jobs[oldest].created) {
				oldest = key
			}
		}
		delete(s.jobs, oldest)
	}
	runCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	job := &TerraformerJob{ID: id, Operation: input.Operation, Provider: input.Provider, Status: "running", Message: "Reading cloud infrastructure through Terraformer. No terraform apply is run.", Artifacts: []ImportArtifact{}, created: time.Now(), cancel: cancel, request: input}
	if len(plan) > 0 {
		job.Operation = "import-plan"
	}
	s.jobs[id] = job
	s.busy = true
	snapshot := *job
	s.mu.Unlock()
	time.AfterFunc(30*time.Minute, func() {
		s.mu.Lock()
		delete(s.jobs, id)
		s.mu.Unlock()
	})
	go s.execute(runCtx, job, args, plan)
	return &snapshot, nil
}

func (s *terraformerService) execute(ctx context.Context, job *TerraformerJob, args []string, plan []byte) {
	var artifacts []ImportArtifact
	var savedPlan []byte
	dir, err := os.MkdirTemp("", "governance-terraformer-")
	if err == nil {
		output := filepath.Join(dir, "output")
		args = append(args, "--path-output="+output, "--path-pattern={output}/{provider}/{service}/")
		if len(plan) > 0 {
			// Only server-created plans are accepted; force every output path back into this job.
			var data map[string]json.RawMessage
			err = json.Unmarshal(plan, &data)
			var options map[string]json.RawMessage
			if err == nil {
				err = json.Unmarshal(data["Options"], &options)
			}
			if err == nil && options == nil {
				err = fmt.Errorf("missing plan options")
			}
			if err == nil {
				options["PathOutput"], _ = json.Marshal(output)
				options["PathPattern"], _ = json.Marshal("{output}/{provider}/{service}/")
				options["State"], _ = json.Marshal("local")
				options["Bucket"], _ = json.Marshal("")
				data["Options"], err = json.Marshal(options)
			}
			if err == nil {
				plan, err = json.Marshal(data)
			}
			planfile := filepath.Join(dir, "import-plan.json")
			if err == nil {
				err = os.WriteFile(planfile, plan, 0600)
			}
			args = []string{"import", "plan", planfile}
		}
		runCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		outputError := make(chan error, 1)
		go func() {
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-runCtx.Done():
					return
				case <-ticker.C:
					if _, _, walkErr := readImportArtifacts(output, false); walkErr != nil && !os.IsNotExist(walkErr) {
						outputError <- walkErr
						cancel()
						return
					}
				}
			}
		}()
		if err == nil {
			_, err = s.run(runCtx, s.workdir, args, false)
		}
		close(done)
		cancel()
		select {
		case outputErr := <-outputError:
			err = outputErr
		default:
		}
		if err == nil {
			artifacts, savedPlan, err = readImportArtifacts(output, true)
		}
		if cleanupErr := os.RemoveAll(dir); cleanupErr != nil {
			err = errImportCleanup
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer job.cancel()
	s.busy = false
	if err != nil {
		job.Status = "failed"
		job.Message = "Terraformer did not complete. Verify cloud credentials, provider scope and initialized provider plugins in TERRAFORMER_WORKDIR. Output is limited to 250 files, 8 MiB each and 32 MiB total. Raw CLI logs are withheld because they may contain credentials."
		for _, safeError := range []error{errImportCredentials, errImportLimit, errImportEmpty, errImportPlans, errImportCleanup} {
			if errors.Is(err, safeError) {
				job.Message = safeError.Error()
				break
			}
		}
		if ctx.Err() != nil {
			job.Status = "cancelled"
			job.Message = "Terraformer operation cancelled or reached its five-minute limit."
		}
		return
	}
	job.Status = "succeeded"
	job.Message = "Terraformer completed. Generated files may contain sensitive infrastructure data; review before sharing."
	job.Artifacts = artifacts
	job.plan = savedPlan
	job.CanImportPlan = job.Operation == "plan" && len(savedPlan) > 0
}

func readImportArtifacts(root string, read bool) ([]ImportArtifact, []byte, error) {
	artifacts := []ImportArtifact{}
	var plan []byte
	total, count := int64(0), 0
	err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		count++
		if count > maxImportFiles {
			return errImportLimit
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("unsupported or excessive import output")
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		if info.Size() > maxImportFileBytes || total > maxImportBytes {
			return errImportLimit
		}
		relative, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if strings.ContainsAny(relative, "\\:\x00\r\n") || strings.HasPrefix(relative, "../") {
			return fmt.Errorf("unsafe import output path")
		}
		if containsServerCredential([]byte(relative)) {
			return errImportCredentials
		}
		if !strings.HasSuffix(relative, ".tf") && !strings.HasSuffix(relative, ".tfstate") && filepath.Base(relative) != "plan.json" {
			return nil
		}
		var data []byte
		if read {
			f, err := os.Open(name)
			if err != nil {
				return err
			}
			data, err = io.ReadAll(io.LimitReader(f, maxImportFileBytes+1))
			closeErr := f.Close()
			if err != nil || closeErr != nil || len(data) > maxImportFileBytes {
				return fmt.Errorf("cannot read bounded import output")
			}
			if containsServerCredential(data) {
				return errImportCredentials
			}
			if filepath.Base(relative) == "plan.json" {
				if plan != nil {
					return errImportPlans
				}
				plan = data
			}
		}
		artifacts = append(artifacts, ImportArtifact{Name: relative, Size: int(info.Size()), data: data})
		return nil
	})
	if err == nil && read && len(artifacts) == 0 {
		err = errImportEmpty
	}
	return artifacts, plan, err
}

func containsServerCredential(data []byte) bool {
	for _, entry := range os.Environ() {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || value == "" {
			continue
		}
		sensitive := name == "GITHUB_TOKEN" || len(value) >= 8 && (strings.Contains(name, "TOKEN") || strings.Contains(name, "SECRET") || strings.Contains(name, "PASSWORD") || strings.HasSuffix(name, "_KEY"))
		if sensitive {
			encoded, _ := json.Marshal(value)
			quoted := strconv.Quote(value)
			if bytes.Contains(data, []byte(value)) || bytes.Contains(data, encoded[1:len(encoded)-1]) || bytes.Contains(data, []byte(quoted[1:len(quoted)-1])) {
				return true
			}
		}
	}
	return false
}

func (s *terraformerService) snapshot(id string) (*TerraformerJob, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job := s.jobs[id]
	if job == nil || time.Since(job.created) > 30*time.Minute {
		delete(s.jobs, id)
		return nil, fmt.Errorf("import job expired or does not exist")
	}
	copy := *job
	copy.Artifacts = append([]ImportArtifact(nil), job.Artifacts...)
	return &copy, nil
}

func importArchive(job *TerraformerJob) ([]byte, error) {
	var data bytes.Buffer
	writer := zip.NewWriter(&data)
	for _, file := range job.Artifacts {
		if containsServerCredential(file.data) {
			return nil, fmt.Errorf("output contains server credentials and cannot be downloaded")
		}
		entry, err := writer.Create(file.Name)
		if err != nil {
			return nil, err
		}
		if _, err = entry.Write(file.data); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return data.Bytes(), nil
}

func (s *terraformerService) register(mux *http.ServeMux) {
	mux.HandleFunc("/api/terraformer", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			http.Error(w, "GET required", 405)
			return
		}
		info, err := s.capabilities(r.Context())
		if err != nil {
			http.Error(w, err.Error(), 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(info)
	})
	mux.HandleFunc("/api/terraformer/provider", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			http.Error(w, "GET required", 405)
			return
		}
		info, err := s.provider(r.Context(), r.URL.Query().Get("name"))
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(info)
	})
	mux.HandleFunc("/api/terraformer/jobs", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST required", 405)
			return
		}
		var input TerraformerRequest
		r.Body = http.MaxBytesReader(w, r.Body, 65536)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil {
			http.Error(w, "invalid Terraformer input; credentials must be configured on the server, not submitted here", 400)
			return
		}
		var extra interface{}
		if decoder.Decode(&extra) != io.EOF {
			http.Error(w, "provide one JSON request", 400)
			return
		}
		job, err := s.start(r.Context(), input, nil)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(202)
		json.NewEncoder(w).Encode(job)
	})
	mux.HandleFunc("/api/terraformer/jobs/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/terraformer/jobs/"), "/")
		if len(parts) > 2 || len(parts[0]) != 32 {
			http.NotFound(w, r)
			return
		}
		job, err := s.snapshot(parts[0])
		if err != nil {
			http.Error(w, err.Error(), 404)
			return
		}
		action := ""
		if len(parts) == 2 {
			action = parts[1]
		}
		if action == "cancel" && r.Method == "POST" {
			job.cancel()
			w.WriteHeader(204)
			return
		}
		if action == "import" && r.Method == "POST" {
			if !job.CanImportPlan {
				http.Error(w, "choose a completed server-created plan", 400)
				return
			}
			input := job.request
			input.Operation = "import"
			next, err := s.start(r.Context(), input, job.plan)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(next)
			return
		}
		if r.Method != "GET" {
			http.Error(w, "method not allowed", 405)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if action == "" {
			json.NewEncoder(w).Encode(job)
			return
		}
		if job.Status != "succeeded" {
			http.Error(w, "operation has not completed successfully", 409)
			return
		}
		if action == "download" {
			data, err := importArchive(job)
			if err != nil {
				http.Error(w, err.Error(), 422)
				return
			}
			w.Header().Set("Content-Type", "application/zip")
			w.Header().Set("Content-Disposition", `attachment; filename="terraformer-output.zip"`)
			w.Write(data)
			return
		}
		if action == "source" {
			files := []File{}
			for _, artifact := range job.Artifacts {
				if strings.HasSuffix(artifact.Name, ".tf") {
					if containsServerCredential(artifact.data) {
						http.Error(w, "source contains server credentials and cannot be displayed", 422)
						return
					}
					files = append(files, File{Name: artifact.Name, Code: string(artifact.data)})
				}
			}
			if len(files) == 0 {
				http.Error(w, "this operation produced no .tf source; import the saved plan first", 422)
				return
			}
			if _, err := Parse(files); err != nil {
				http.Error(w, err.Error(), 422)
				return
			}
			json.NewEncoder(w).Encode(files)
			return
		}
		http.NotFound(w, r)
	})
}
