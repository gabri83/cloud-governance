package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/GoogleCloudPlatform/terraformer/governance"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errors io.Writer) int {
	flags := flag.NewFlagSet("cloud-governance-checker", flag.ContinueOnError)
	flags.SetOutput(errors)
	listen := flags.String("listen", "127.0.0.1:8080", "Loopback address for the local web app")
	check := flags.String("check", "", "Scan a directory and exit 1 if critical findings exist")
	policyPath := flags.String("policy", "", "Tagging policy YAML file (optional)")
	provider := flags.String("provider", "auto", "Provider scope: auto, aws, azure or google")
	asJSON := flags.Bool("json", false, "Print source-free JSON findings in check mode")
	workflow := flags.Bool("workflow", false, "Print a GitHub Actions workflow and exit")
	checkerRepo := flags.String("checker-repository", "gabri83/cloud-governance", "Published checker repository for generated workflows")
	checkerRef := flags.String("checker-ref", "main", "Published checker revision for generated workflows; prefer a commit SHA")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(errors, "unexpected positional arguments")
		return 2
	}
	if err := governance.ValidateProvider(*provider); err != nil {
		fmt.Fprintln(errors, err)
		return 2
	}
	policySource := ""
	if *policyPath != "" {
		f, err := os.Open(*policyPath)
		if err != nil {
			fmt.Fprintln(errors, "cannot read policy file")
			return 2
		}
		data, readErr := io.ReadAll(io.LimitReader(f, 65537))
		closeErr := f.Close()
		if readErr != nil || closeErr != nil || len(data) > 65536 {
			fmt.Fprintln(errors, "cannot read policy or policy exceeds 64 KiB")
			return 2
		}
		policySource = string(data)
	}
	policy, err := governance.LoadPolicy(policySource)
	if err != nil {
		fmt.Fprintln(errors, err)
		return 2
	}
	if *workflow {
		text, err := governance.GenerateWorkflow(governance.WorkflowInput{Repository: *checkerRepo, Ref: *checkerRef, Policy: policySource, Provider: *provider})
		if err != nil {
			fmt.Fprintln(errors, err)
			return 2
		}
		fmt.Fprint(out, text)
		return 0
	}
	if *check != "" {
		p, err := governance.ReadDirectory(*check)
		if err != nil {
			fmt.Fprintln(errors, err)
			return 2
		}
		if err := governance.ConfigureProvider(p, *provider, policy); err != nil {
			fmt.Fprintln(errors, err)
			return 2
		}
		findings := governance.Check(p, policy)
		summary := governance.Summarize(p, findings)
		if *asJSON {
			if err := json.NewEncoder(out).Encode(struct {
				Summary  governance.Summary   `json:"summary"`
				Findings []governance.Finding `json:"findings"`
			}{summary, findings}); err != nil {
				fmt.Fprintln(errors, "cannot write findings")
				return 2
			}
		} else {
			if summary.Coverage == "not_assessed" {
				fmt.Fprintf(out, "Cloud Governance Checker: Not assessed; %d findings\n", len(findings))
			} else {
				fmt.Fprintf(out, "Cloud Governance Checker: score %d/100, %d assessed resources, %d findings\n", summary.Score, summary.Assessed, len(findings))
				if summary.Taggable > 0 {
					fmt.Fprintf(out, "Tag/label compliance: %d%%\n", summary.TagCompliance)
				}
			}
			for _, r := range summary.Unassessed {
				fmt.Fprintf(out, "Not assessed %s %s: %s\n", r.File, r.Resource, r.Reason)
			}
			for _, f := range findings {
				fmt.Fprintf(out, "%s %s %s:%d %s: %s\n", f.Severity, f.Rule, f.File, f.Line, f.Resource, f.Message)
			}
		}
		if summary.Severity["critical"] > 0 {
			return 1
		}
		if summary.Coverage == "not_assessed" {
			return 2
		}
		for _, r := range summary.Unassessed {
			if r.Reason == "No resource rule coverage" {
				return 2
			}
		}
		return 0
	}
	host, _, err := net.SplitHostPort(*listen)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() {
		fmt.Fprintln(errors, "listen must be a loopback IP address and port")
		return 2
	}
	server := &http.Server{Addr: *listen, Handler: governance.NewHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 45 * time.Second, WriteTimeout: 120 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 16}
	log.Printf("Cloud Governance Checker: http://%s", *listen)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(errors, err)
		return 2
	}
	return 0
}
