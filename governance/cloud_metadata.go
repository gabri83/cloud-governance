package governance

import (
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

func metadataValues(body *hclsyntax.Body, field string) (map[string]cty.Value, bool) {
	a := body.Attributes[field]
	if a == nil {
		return map[string]cty.Value{}, true
	}
	value, ok := literal(a.Expr)
	if !ok || !(value.Type().IsObjectType() || value.Type().IsMapType()) {
		return nil, false
	}
	return value.AsValueMap(), true
}

func googleContext(c *Context) *Context {
	policy := Policy{Required: []string{}, Allowed: map[string][]string{}}
	for _, key := range c.Policy.Required {
		policy.Required = append(policy.Required, strings.ToLower(key))
	}
	for key, values := range c.Policy.Allowed {
		policy.Allowed[strings.ToLower(key)] = values
	}
	return &Context{Project: c.Project, Policy: policy}
}

func googleDefaultLabels(c *Context, r *Resource) (map[string]cty.Value, bool) {
	provider, alias := "google", ""
	if a := r.Block.Body.Attributes["provider"]; a != nil {
		t, diags := hcl.AbsTraversalForExpr(a.Expr)
		if diags.HasErrors() || len(t) < 1 || len(t) > 2 {
			return nil, false
		}
		root, ok := t[0].(hcl.TraverseRoot)
		if !ok || (root.Name != "google" && root.Name != "google-beta") {
			return nil, false
		}
		provider = root.Name
		if len(t) == 2 {
			attr, ok := t[1].(hcl.TraverseAttr)
			if !ok {
				return nil, false
			}
			alias = attr.Name
		}
	}
	for file, body := range c.Project.Bodies {
		if moduleDir(file) != moduleDir(r.File) {
			continue
		}
		for _, b := range body.Blocks {
			if b.Type != "provider" || len(b.Labels) != 1 || b.Labels[0] != provider {
				continue
			}
			foundAlias := ""
			if a := b.Body.Attributes["alias"]; a != nil {
				value, ok := literal(a.Expr)
				if !ok {
					return nil, false
				}
				foundAlias, ok = text(value)
				if !ok {
					return nil, false
				}
			}
			if foundAlias == alias {
				return metadataValues(b.Body, "default_labels")
			}
		}
	}
	return map[string]cty.Value{}, alias == ""
}
