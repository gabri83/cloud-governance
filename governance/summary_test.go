package governance

import (
	"net/http/httptest"
	"testing"
)

func TestDemoProjectsAndSummaries(t *testing.T) {
	policy, err := LoadPolicy("")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"clean", "missing-tags", "messy"} {
		t.Run(name, func(t *testing.T) {
			code, err := web.ReadFile("samples/" + name + "/main.tf")
			if err != nil {
				t.Fatal(err)
			}
			p, err := Parse([]File{{"main.tf", string(code)}})
			if err != nil {
				t.Fatal(err)
			}
			findings := Check(p, policy)
			summary := Summarize(p, findings)
			if name == "clean" && (len(findings) != 0 || summary.Score != 100 || summary.TagCompliance != 100) {
				t.Fatalf("%+v %+v", summary, findings)
			}
			if name == "missing-tags" && (len(findings) != 3 || summary.TagCompliance != 0) {
				t.Fatalf("%+v %+v", summary, findings)
			}
			if name == "messy" && (summary.Severity["critical"] == 0 || summary.Score >= 100) {
				t.Fatalf("%+v", summary)
			}
			if _, err := GenerateFixes(p, policy); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLocalRequestBoundary(t *testing.T) {
	for _, tc := range []struct {
		host, origin string
		status       int
	}{
		{"evil.example", "", 403}, {"localhost", "https://evil.example", 403}, {"localhost", "http://localhost", 200},
	} {
		request := httptest.NewRequest("GET", "/", nil)
		request.Host = tc.host
		if tc.origin != "" {
			request.Method = "POST"
			request.URL.Path = "/api/samples/clean"
			request.Header.Set("Origin", tc.origin)
		}
		response := httptest.NewRecorder()
		NewHandler().ServeHTTP(response, request)
		if response.Code != tc.status {
			t.Fatalf("%s %s: %d", tc.host, tc.origin, response.Code)
		}
	}
}
