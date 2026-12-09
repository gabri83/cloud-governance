package governance

import (
	"regexp"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

var SecretsRule = Rule{ID: "SECRET", Severity: "critical"}

func init() { SecretsRule.ProjectCheck = checkSecrets; SecretsRule.Fix = fixSecret }

func fixSecret(c *Context, r *Resource, f Finding) ([]Edit, string) {
	if r.Block.Type == "variable" && f.Target.Name == "default" {
		return []Edit{{File: r.File, Start: r.Block.Range().Start.Byte, Attribute: "default", Remove: true}, set(r, "sensitive", "true")}, "Provide this sensitive input externally and rotate any real exposed credential."
	}
	typ := "any"
	if v, ok := literal(f.Target.Expr); ok {
		typ = typeExpression(v.Type())
	}
	ref, decl, err := variable(c, r, f, "credential", typ, "length(INPUT) > 0", true)
	if err != nil {
		return nil, err.Error()
	}
	// Locate nested attributes by original source identity.
	owner := attributeOwner(r.Block, f.Target)
	if owner == nil {
		return nil, "Cannot identify the credential's owning block; replace it with a sensitive input manually."
	}
	return []Edit{decl, setNode(r.File, owner, f.Target.Name, ref)}, "Provide the generated sensitive input externally and rotate any real exposed credential."
}

var accessKeyPattern = regexp.MustCompile(`(?:AKIA|ASIA)[A-Z0-9]{16}`)

func secretName(key string) bool {
	key = strings.ToLower(key)
	if strings.HasSuffix(key, "_arn") || strings.HasSuffix(key, "secret_name") || strings.HasSuffix(key, "secret_id") {
		return false
	}
	for _, term := range []string{"password", "secret", "access_key", "private_key", "api_key", "api_token", "auth_token"} {
		if strings.Contains(key, term) {
			return true
		}
	}
	return key == "token"
}

func secretValue(key string, v cty.Value) bool {
	if v.IsNull() || !v.IsKnown() {
		return false
	}
	if s, ok := text(v); ok {
		return s != "" && (secretName(key) || accessKeyPattern.MatchString(s) || strings.Contains(s, "PRIVATE KEY-----"))
	}
	if v.Type().IsObjectType() || v.Type().IsMapType() {
		for k, child := range v.AsValueMap() {
			if secretValue(k, child) {
				return true
			}
		}
	} else if v.CanIterateElements() {
		for it := v.ElementIterator(); it.Next(); {
			_, child := it.Element()
			if secretValue(key, child) {
				return true
			}
		}
	}
	return false
}

func checkSecrets(c *Context) []Finding {
	var out []Finding
	for _, file := range c.Project.Files {
		for _, block := range c.Project.Bodies[file.Name].Blocks {
			r := Resource{File: file.Name, Type: block.Type, Name: strings.Join(block.Labels, "."), Line: block.TypeRange.Start.Line, Block: block}
			if block.Type == "resource" && len(block.Labels) == 2 {
				r.Type, r.Name = block.Labels[0], block.Labels[1]
			}
			hclsyntax.VisitAll(block.Body, func(node hclsyntax.Node) hcl.Diagnostics {
				a, ok := node.(*hclsyntax.Attribute)
				if !ok {
					return nil
				}
				key := a.Name
				if block.Type == "variable" && key == "default" && len(block.Labels) == 1 {
					key = block.Labels[0]
				}
				if expressionHasSecret(a.Expr, key) {
					f := finding(SecretsRule, &r, "Hardcoded credential found; use a sensitive input and rotate any real exposed credential.", a.Range().String())
					f.Line = a.Range().Start.Line
					f.Target = a
					f.Node = block
					out = append(out, f)
				}

				return nil
			})
		}
	}
	return out
}

func expressionHasSecret(expr hclsyntax.Expression, key string) bool {
	if v, ok := literal(expr); ok {
		return secretValue(key, v)
	}
	switch e := expr.(type) {
	case *hclsyntax.ObjectConsExpr:
		for _, item := range e.Items {
			v, ok := literal(item.KeyExpr)
			k, isString := text(v)
			if ok && isString && expressionHasSecret(item.ValueExpr, k) {
				return true
			}
		}
	case *hclsyntax.TupleConsExpr:
		for _, child := range e.Exprs {
			if expressionHasSecret(child, key) {
				return true
			}
		}
	case *hclsyntax.TemplateExpr:
		for _, part := range e.Parts {
			if expressionHasSecret(part, key) {
				return true
			}
		}
	case *hclsyntax.FunctionCallExpr:
		for _, arg := range e.Args {
			if expressionHasSecret(arg, key) {
				return true
			}
		}
	case *hclsyntax.ConditionalExpr:
		return expressionHasSecret(e.TrueResult, key) || expressionHasSecret(e.FalseResult, key)
	case *hclsyntax.ParenthesesExpr:
		return expressionHasSecret(e.Expression, key)
	}
	return false
}
