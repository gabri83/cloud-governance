package governance

import (
	"encoding/json"
	"sort"
)

type Summary struct {
	Coverage         string               `json:"coverage"`
	Providers        []string             `json:"providers"`
	SelectedProvider string               `json:"selectedProvider"`
	Assessed         int                  `json:"assessed"`
	Unassessed       []UnassessedResource `json:"unassessed"`
	Score            int                  `json:"score"`
	Severity         map[string]int       `json:"severity"`
	TagCompliance    int                  `json:"tagCompliance"`
	Resources        int                  `json:"resources"`
	Taggable         int                  `json:"taggable"`
}

func (s Summary) MarshalJSON() ([]byte, error) {
	type fields Summary
	score, tags := &s.Score, &s.TagCompliance
	if s.Coverage == "not_assessed" {
		score = nil
	}
	if s.Taggable == 0 {
		tags = nil
	}
	return json.Marshal(struct {
		*fields
		Score         *int `json:"score"`
		TagCompliance *int `json:"tagCompliance"`
	}{(*fields)(&s), score, tags})
}

func Summarize(p *Project, findings []Finding) Summary {
	s := Summary{Score: 100, Coverage: "assessed", Providers: []string{}, SelectedProvider: p.Provider, Unassessed: []UnassessedResource{}, Severity: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}, TagCompliance: 100, Resources: len(p.Resources)}
	if s.SelectedProvider == "" {
		s.SelectedProvider = "auto"
	}
	providers := map[string]bool{}
	for i := range p.Resources {
		r := &p.Resources[i]
		provider := ResourceProvider(r.Type)
		providers[provider] = true
		if assessedResource(p, r) {
			s.Assessed++
			continue
		}
		reason := "No resource rule coverage"
		if !p.selected(provider) {
			reason = "Outside selected provider"
		}
		s.Unassessed = append(s.Unassessed, UnassessedResource{r.File, r.Type + "." + r.Name, provider, reason})
	}
	for provider := range providers {
		s.Providers = append(s.Providers, provider)
	}
	sort.Strings(s.Providers)
	if len(s.Unassessed) > 0 {
		s.Coverage = "partial"
	}
	if s.Assessed == 0 {
		s.Coverage = "not_assessed"
	}
	penalty := 0
	failedTags := map[string]bool{}
	weights := map[string]int{"critical": 25, "high": 15, "medium": 5, "low": 1}
	for _, f := range findings {
		s.Severity[f.Severity]++
		penalty += weights[f.Severity]
		if f.Rule == "TAG001" || f.Rule == "AZURE-TAGS" || f.Rule == "GCP-LABELS" {
			failedTags[f.File+":"+f.Resource] = true
		}
	}
	compliant := 0
	for _, r := range p.Resources {
		if !assessedResource(p, &r) || untaggable[r.Type] || ResourceProvider(r.Type) != "aws" && cloudMetadata[r.Type] == "" {
			continue
		}
		s.Taggable++
		if !failedTags[r.File+":"+r.Type+"."+r.Name] {
			compliant++
		}
	}
	if s.Taggable > 0 {
		s.TagCompliance = 100 * compliant / s.Taggable
	}
	divisor := s.Assessed
	if divisor == 0 {
		divisor = 1
	}
	s.Score -= (penalty + divisor - 1) / divisor
	if s.Score < 0 {
		s.Score = 0
	}
	if s.Coverage == "not_assessed" {
		s.Score = 0
	}
	return s
}
