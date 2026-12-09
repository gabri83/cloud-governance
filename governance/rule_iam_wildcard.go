package governance

import (
	"encoding/json"
	"strings"

	"github.com/hashicorp/hcl/v2/hclsyntax"
)

var IAMWildcardRule = Rule{ID: "IAM-WILDCARD", Severity: "high"}

func init() {
	IAMWildcardRule.Check = checkIAMWildcard
	IAMWildcardRule.ProjectCheck = checkIAMProject
	IAMWildcardRule.Fix = fixPolicyInput
}

func fixPolicyInput(c *Context, r *Resource, f Finding) ([]Edit, string) {
	if f.Target == nil {
		return nil, "Identify the policy expression and supply reviewed least-privilege permissions."
	}
	if r.Block.Type == "data" {
		ref, decl, err := variable(c, r, f, f.Target.Name, "list(string)", `length(INPUT) > 0 && alltrue([for value in INPUT : length(trimspace(value)) > 0 && value != "*"])`, false)
		if err != nil {
			return nil, err.Error()
		}
		node := attributeOwner(r.Block, f.Target)
		if node == nil {
			return nil, "Review the policy document statement manually."
		}
		return []Edit{decl, setNode(r.File, node, f.Target.Name, ref)}, "Supply approved least-privilege actions or resource ARNs; dynamic values remain unverified."
	}
	ref, decl, err := variable(c, r, f, "approved_policy", "string", "can(jsondecode(INPUT))", false)
	if err != nil {
		return nil, err.Error()
	}
	// A policy document is an indivisible expression; never invent IAM permissions.
	node := attributeOwner(r.Block, f.Target)
	if node == nil {
		return nil, "Review the policy expression manually."
	}
	return []Edit{decl, setNode(r.File, node, f.Target.Name, ref)}, "Supply a reviewed least-privilege JSON policy. This proposal is not considered resolved until its actions and ARNs can be verified."
}

func checkIAMProject(c *Context) []Finding {
	var out []Finding
	for i := range c.Project.Resources {
		out = append(out, checkIAMWildcard(c, &c.Project.Resources[i])...)
	}
	for _, file := range c.Project.Files {
		for _, b := range c.Project.Bodies[file.Name].Blocks {
			if b.Type != "data" || len(b.Labels) != 2 || b.Labels[0] != "aws_iam_policy_document" {
				continue
			}
			r := Resource{File: file.Name, Type: "data.aws_iam_policy_document", Name: b.Labels[1], Line: b.TypeRange.Start.Line, Block: b}
			for _, statement := range children(b.Body, "statement") {
				for _, key := range []string{"actions", "resources"} {
					a := statement.Body.Attributes[key]
					if a == nil {
						continue
					}
					v, ok := literal(a.Expr)
					wildcard := false
					if ok && v.CanIterateElements() {
						for it := v.ElementIterator(); it.Next(); {
							_, child := it.Element()
							if s, isString := text(child); isString && s == "*" {
								wildcard = true
							}
						}
					}
					if ok && !wildcard {
						continue
					}
					f := finding(IAMWildcardRule, &r, "IAM policy document contains wildcard permissions or cannot be verified.", a.Range().String())
					f.Node, f.Target, f.Line = b, a, a.Range().Start.Line
					out = append(out, f)
				}
			}
		}
	}
	return out
}

func policyDocument(expr hclsyntax.Expression) (interface{}, bool) {
	v, ok := literal(expr)
	s, str := text(v)
	if !ok || !str {
		return nil, false
	}
	var doc interface{}
	if json.Unmarshal([]byte(s), &doc) != nil {
		return nil, false
	}
	return doc, true
}

func iamWildcard(value interface{}) bool {
	switch v := value.(type) {
	case map[string]interface{}:
		for k, child := range v {
			if (k == "Action" || k == "Resource") && containsWildcard(child) {
				return true
			}
			if iamWildcard(child) {
				return true
			}
		}
	case []interface{}:
		for _, child := range v {
			if iamWildcard(child) {
				return true
			}
		}
	}
	return false
}

func checkIAMWildcard(_ *Context, r *Resource) []Finding {
	if !strings.HasPrefix(r.Type, "aws_iam_") {
		return nil
	}
	var out []Finding
	for _, key := range []string{"policy", "assume_role_policy"} {
		a := r.Block.Body.Attributes[key]
		if a == nil {
			continue
		}
		doc, ok := policyDocument(a.Expr)
		if !ok || iamWildcard(doc) {
			f := finding(IAMWildcardRule, r, "IAM policy grants wildcard actions or resources, or needs dynamic-policy review.", key)
			f.Target = a
			f.Manual = "Supply approved actions and resource ARNs; least-privilege permissions cannot be inferred safely."
			out = append(out, f)
		}
	}
	for _, b := range children(r.Block.Body, "inline_policy") {
		a := b.Body.Attributes["policy"]
		if a == nil {
			continue
		}
		doc, ok := policyDocument(a.Expr)
		if !ok || iamWildcard(doc) {
			f := finding(IAMWildcardRule, r, "Inline IAM policy grants wildcard permissions or cannot be verified.", b.Range().String())
			f.Target = a
			f.Manual = "Supply approved actions and resource ARNs."
			out = append(out, f)
		}
	}
	return out
}
