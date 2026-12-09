package governance

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPullRequestFlow(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "fake-environment-token")
	source := `resource "aws_ebs_volume" "disk" {
encrypted = false
tags = { Owner="platform", Environment="dev", CostCentre="demo", Project="test" }
}`
	sha := strings.Repeat("a", 40)
	var writes []string
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.github.com" || r.Header.Get("Authorization") != "Bearer fake-environment-token" {
			t.Fatal("incorrect credential destination")
		}
		body := "{}"
		if r.Method == "GET" {
			switch {
			case r.URL.Path == "/repos/owner/repo":
				body = `{"default_branch":"main"}`
			case strings.Contains(r.URL.Path, "/git/ref/"):
				body = fmt.Sprintf(`{"object":{"sha":%q}}`, sha)
			case strings.Contains(r.URL.Path, "/git/commits/"):
				body = fmt.Sprintf(`{"tree":{"sha":%q}}`, sha)
			case strings.Contains(r.URL.Path, "/git/trees/"):
				body = fmt.Sprintf(`{"tree":[{"path":"main.tf","mode":"100644","type":"blob","sha":%q}]}`, sha)
			case strings.Contains(r.URL.Path, "/git/blobs/"):
				body = fmt.Sprintf(`{"encoding":"base64","content":%q}`, base64.StdEncoding.EncodeToString([]byte(source)))
			default:
				t.Fatalf("unexpected GET %s", r.URL)
			}
		} else {
			writes = append(writes, r.URL.Path)
			var data map[string]interface{}
			if json.NewDecoder(r.Body).Decode(&data) != nil {
				t.Fatal("invalid request JSON")
			}
			switch r.URL.Path {
			case "/repos/owner/repo/git/trees":
				tree := data["tree"].([]interface{})
				content := tree[0].(map[string]interface{})["content"].(string)
				if !strings.Contains(content, "encrypted = true") {
					t.Fatal(content)
				}
				if data["base_tree"] != sha {
					t.Fatal("atomic tree must preserve unchanged files")
				}
				body = fmt.Sprintf(`{"sha":%q}`, sha)
			case "/repos/owner/repo/git/commits":
				body = fmt.Sprintf(`{"sha":%q}`, sha)
			case "/repos/owner/repo/git/refs":
				if !strings.HasPrefix(data["ref"].(string), "refs/heads/governance/fixes-") {
					t.Fatal("must create new branch")
				}
			case "/repos/owner/repo/pulls":
				description := data["body"].(string)
				if !strings.Contains(description, "EBS-ENCRYPTION") || !strings.Contains(description, "100/100") || strings.Contains(description, "fake-environment-token") {
					t.Fatal("incorrect PR description")
				}
				if data["draft"] != true {
					t.Fatal("configurable fixes must be reviewable first")
				}
				body = `{"html_url":"https://github.com/owner/repo/pull/42"}`
			default:
				t.Fatalf("unexpected write %s", r.URL)
			}
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})
	result, err := createPullRequest(context.Background(), PullRequestInput{Source: Input{Code: source}, Repository: "https://github.com/owner/repo"}, transport)
	if err != nil {
		t.Fatal(err)
	}
	if len(writes) != 4 || result.URL != "https://github.com/owner/repo/pull/42" || result.After != 100 {
		t.Fatalf("%+v %v", result, writes)
	}
}

func TestPullRequestRejectsStaleSourceWithoutWrites(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "fake-token")
	sha := strings.Repeat("a", 40)
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" {
			t.Fatal("must not write when source differs")
		}
		body := `{"default_branch":"main"}`
		switch {
		case strings.Contains(r.URL.Path, "/git/ref/"):
			body = fmt.Sprintf(`{"object":{"sha":%q}}`, sha)
		case strings.Contains(r.URL.Path, "/git/commits/"):
			body = fmt.Sprintf(`{"tree":{"sha":%q}}`, sha)
		case strings.Contains(r.URL.Path, "/git/trees/"):
			body = fmt.Sprintf(`{"tree":[{"path":"main.tf","mode":"100644","type":"blob","sha":%q}]}`, sha)
		case strings.Contains(r.URL.Path, "/git/blobs/"):
			body = `{"encoding":"base64","content":"Y2hhbmdlZA=="}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})
	_, err := createPullRequest(context.Background(), PullRequestInput{Source: Input{Code: `resource "aws_ebs_volume" "x" { encrypted = false }`}, Repository: "https://github.com/owner/repo"}, transport)
	if err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("%v", err)
	}
}

func TestGitHubTokenRemainsServerSide(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "fake-never-display")
	request := httptest.NewRequest("GET", "/api/config", nil)
	request.Host = "localhost"
	rec := httptest.NewRecorder()
	NewHandler().ServeHTTP(rec, request)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "fake-never-display") || !strings.Contains(rec.Body.String(), "true") {
		t.Fatal(rec.Body)
	}
	t.Setenv("GITHUB_TOKEN", "")
	_, err := createPullRequest(context.Background(), PullRequestInput{}, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("must not make requests without a token")
		return nil, nil
	}))
	if err == nil || !strings.Contains(err.Error(), "GITHUB_TOKEN") {
		t.Fatal("missing explicit configuration error")
	}
}
