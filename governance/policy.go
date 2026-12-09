package governance

import (
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

const DefaultPolicyYAML = `required_tags:
  - Owner
  - Environment
  - CostCentre
  - Project
allowed_values:
  Environment: [dev, staging, prod]
`

type Policy struct {
	Required []string            `yaml:"required_tags" json:"required_tags"`
	Allowed  map[string][]string `yaml:"allowed_values" json:"allowed_values"`
}

func LoadPolicy(source string) (Policy, error) {
	if source == "" {
		source = DefaultPolicyYAML
	}
	var p Policy
	d := yaml.NewDecoder(strings.NewReader(source))
	d.KnownFields(true)
	if len(source) > 65536 || d.Decode(&p) != nil {
		return p, fmt.Errorf("invalid tagging policy YAML")
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF {
		return p, fmt.Errorf("provide one YAML policy document")
	}
	if len(p.Required) == 0 || len(p.Required) > 32 || len(p.Allowed) > 64 {
		return p, fmt.Errorf("policy must contain required_tags")
	}
	seen := map[string]bool{}
	for _, k := range p.Required {
		if strings.TrimSpace(k) == "" || seen[k] {
			return p, fmt.Errorf("required_tags must be nonempty and unique")
		}
		seen[k] = true
	}
	for k, values := range p.Allowed {
		if k == "" || len(values) == 0 || len(values) > 128 {
			return p, fmt.Errorf("allowed_values must contain nonempty lists")
		}
		for _, v := range values {
			if strings.TrimSpace(v) == "" {
				return p, fmt.Errorf("allowed tag values cannot be blank")
			}
		}
	}
	return p, nil
}
