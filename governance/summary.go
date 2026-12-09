package governance

type Summary struct {
	Score         int            `json:"score"`
	Severity      map[string]int `json:"severity"`
	TagCompliance int            `json:"tagCompliance"`
	Resources     int            `json:"resources"`
	Taggable      int            `json:"taggable"`
}

func Summarize(p *Project, findings []Finding) Summary {
	s := Summary{Score: 100, Severity: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}, TagCompliance: 100, Resources: len(p.Resources)}
	penalty := 0
	failedTags := map[string]bool{}
	weights := map[string]int{"critical": 25, "high": 15, "medium": 5, "low": 1}
	for _, f := range findings {
		s.Severity[f.Severity]++
		penalty += weights[f.Severity]
		if f.Rule == "TAG001" {
			failedTags[f.File+":"+f.Resource] = true
		}
	}
	compliant := 0
	for _, r := range p.Resources {
		if untaggable[r.Type] {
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
	divisor := len(p.Resources)
	if divisor == 0 {
		divisor = 1
	}
	s.Score -= (penalty + divisor - 1) / divisor
	if s.Score < 0 {
		s.Score = 0
	}
	return s
}
