package governance

import (
	"path"
	"sort"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
)

type Finding struct {
	Signature   string `json:"signature"`
	Resolved    bool   `json:"resolved"`
	AppliedLine int    `json:"appliedLine,omitempty"`
	anchor      string
	ID          string               `json:"id"`
	Rule        string               `json:"rule"`
	Severity    string               `json:"severity"`
	Message     string               `json:"message"`
	File        string               `json:"file"`
	Resource    string               `json:"resource"`
	Line        int                  `json:"line"`
	Key         string               `json:"key,omitempty"`
	Manual      string               `json:"manual,omitempty"`
	Before      string               `json:"before,omitempty"`
	After       string               `json:"after,omitempty"`
	Edits       []Edit               `json:"-"`
	Target      *hclsyntax.Attribute `json:"-"`
	Node        *hclsyntax.Block     `json:"-"`
}

type Edit struct {
	Block     bool
	File      string
	Start     int
	Attribute string
	Value     string
	Append    string
	Remove    bool
}

type Rule struct {
	Provider     string
	ID           string
	Severity     string
	Check        func(*Context, *Resource) []Finding
	Fix          func(*Context, *Resource, Finding) ([]Edit, string)
	ProjectCheck func(*Context) []Finding
}

type Context struct {
	Project *Project
	Policy  Policy
}

func literal(e hclsyntax.Expression) (cty.Value, bool) {
	v, d := e.Value(&hcl.EvalContext{Functions: map[string]function.Function{
		"merge": stdlib.MergeFunc, "jsonencode": stdlib.JSONEncodeFunc,
		"concat": stdlib.ConcatFunc, "toset": stdlib.MakeToFunc(cty.Set(cty.DynamicPseudoType)),
	}})
	return v, !d.HasErrors() && v.IsWhollyKnown() && !v.IsNull()
}

func attribute(b *hclsyntax.Body, key string) (cty.Value, bool) {
	a := b.Attributes[key]
	if a == nil {
		return cty.NilVal, false
	}
	return literal(a.Expr)
}

func text(v cty.Value) (string, bool) {
	if v == cty.NilVal || !v.IsKnown() || v.IsNull() || v.Type() != cty.String {
		return "", false
	}
	return v.AsString(), true
}

func boolIs(b *hclsyntax.Body, key string, want bool) bool {
	v, ok := attribute(b, key)
	return ok && v.Type() == cty.Bool && v.True() == want
}

func children(b *hclsyntax.Body, kind string) []*hclsyntax.Block {
	var out []*hclsyntax.Block
	for _, block := range b.Blocks {
		if block.Type == kind {
			out = append(out, block)
		}
	}
	return out
}

func attributeOwner(root *hclsyntax.Block, target *hclsyntax.Attribute) *hclsyntax.Block {
	for _, a := range root.Body.Attributes {
		if a == target {
			return root
		}
	}
	for _, b := range root.Body.Blocks {
		if owner := attributeOwner(b, target); owner != nil {
			return owner
		}
	}
	return nil
}

func finding(rule Rule, r *Resource, message, key string) Finding {
	line := r.Line
	if a := r.Block.Body.Attributes[key]; a != nil {
		line = a.Range().Start.Line
	}
	return Finding{ID: r.File + ":" + r.Type + "." + r.Name + ":" + rule.ID + ":" + key, Rule: rule.ID,
		Severity: rule.Severity, Message: message, File: r.File, Resource: r.Type + "." + r.Name, Line: line, Key: key}
}

func (c *Context) Source(file string) string {
	for _, f := range c.Project.Files {
		if f.Name == file {
			return f.Code
		}
	}
	return ""
}

func (c *Context) Related(r *Resource, kind, key string) []*Resource {
	if r.Block.Body.Attributes["count"] != nil || r.Block.Body.Attributes["for_each"] != nil {
		return nil
	}
	var matches []*Resource
	for i := range c.Project.Resources {
		other := &c.Project.Resources[i]
		if other.Type != kind || path.Dir(other.File) != path.Dir(r.File) {
			continue
		}
		if other.Block.Body.Attributes["count"] != nil || other.Block.Body.Attributes["for_each"] != nil {
			continue
		}
		a := other.Block.Body.Attributes[key]
		if a == nil {
			continue
		}
		if traversal, d := hcl.AbsTraversalForExpr(a.Expr); !d.HasErrors() && len(traversal) >= 2 {
			root, rootOK := traversal[0].(hcl.TraverseRoot)
			name, nameOK := traversal[1].(hcl.TraverseAttr)
			if rootOK && nameOK && root.Name == r.Type && name.Name == r.Name {
				matches = append(matches, other)
				continue
			}
		}
		v, ok := literal(a.Expr)
		name, isString := text(v)
		target, targetOK := attribute(r.Block.Body, key)
		targetName, targetString := text(target)
		if ok && isString && targetOK && targetString && name == targetName {
			matches = append(matches, other)
		}
	}
	return matches
}

func Check(p *Project, policy Policy) []Finding {
	c := &Context{p, policy}
	out := []Finding{}
	for _, rule := range Rules() {
		provider := rule.Provider
		if provider == "" {
			provider = "aws"
		}
		if rule.ID != SecretsRule.ID && !p.selected(provider) {
			continue
		}
		if rule.ProjectCheck != nil {
			out = append(out, rule.ProjectCheck(c)...)
			continue
		}
		for i := range p.Resources {
			if rule.ID != SecretsRule.ID && ResourceProvider(p.Resources[i].Type) != provider {
				continue
			}
			out = append(out, rule.Check(c, &p.Resources[i])...)
		}
	}
	for i := range out {
		out[i].Signature, out[i].anchor = findingSignature(p, out[i])
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func Rules() []Rule {
	return []Rule{TaggingRule, S3PublicRule, OpenIngressRule, S3EncryptionRule,
		EBSEncryptionRule, RDSEncryptionRule, RDSPublicRule, IAMWildcardRule, SecretsRule,
		AzureTagsRule, AzureStorageRule, AzureBlobRule, AzureIngressRule, AzureSQLPublicRule, AzureSQLEncryptionRule,
		GoogleLabelsRule, GoogleStorageRule, GoogleFirewallRule, GoogleSQLRule, GoogleIAMRule, GoogleExternalIPRule}
}
