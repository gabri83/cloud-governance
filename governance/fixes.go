package governance

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
)

type FixResult struct {
	Files         []File    `json:"files"`
	Findings      []Finding `json:"findings"`
	Remaining     []Finding `json:"remaining"`
	Summary       Summary   `json:"summary"`
	AfterSummary  Summary   `json:"afterSummary"`
	OriginalFiles []File    `json:"originalFiles"`
}

func set(r *Resource, key, value string) Edit {
	return Edit{File: r.File, Start: r.Block.Range().Start.Byte, Attribute: key, Value: value}
}

func setNode(file string, b *hclsyntax.Block, key, value string) Edit {
	return Edit{File: file, Start: b.Range().Start.Byte, Attribute: key, Value: value}
}

func variable(c *Context, r *Resource, f Finding, suffix, typ, validation string, sensitive bool) (string, Edit, error) {
	sum := sha256.Sum256([]byte(f.ID + suffix))
	name := fmt.Sprintf("governance_%x", sum[:6])
	for file, body := range c.Project.Bodies {
		if moduleDir(file) != moduleDir(r.File) {
			continue
		}
		for _, b := range body.Blocks {
			if b.Type == "variable" && len(b.Labels) == 1 && b.Labels[0] == name {
				return "", Edit{}, fmt.Errorf("generated input name conflicts with an existing variable")
			}
		}
	}
	decl := fmt.Sprintf("\nvariable %q {\n  type = %s\n  description = %s\n", name, typ, strconv.Quote("Required governance fix input: "+f.Rule+" "+suffix+". Review before applying Terraform."))
	if sensitive {
		decl += "  sensitive = true\n"
	}
	if validation != "" {
		decl += "  validation {\n    condition = " + strings.ReplaceAll(validation, "INPUT", "var."+name) + "\n    error_message = \"Supply an approved, nonempty value without unrestricted access.\"\n  }\n"
	}
	decl += "}\n"
	return "var." + name, Edit{File: r.File, Append: decl}, nil
}

func exprTokens(source string) (hclwrite.Tokens, error) {
	f, d := hclwrite.ParseConfig([]byte("value = "+source+"\n"), "fix.tf", hcl.InitialPos)
	if d.HasErrors() {
		return nil, fmt.Errorf("generated fix expression is invalid")
	}
	return f.Body().GetAttribute("value").Expr().BuildTokens(nil), nil
}

func applyEdits(p *Project, edits []Edit) ([]File, error) {
	result := append([]File(nil), p.Files...)
	for i := range result {
		file := &result[i]
		var own []Edit
		for _, e := range edits {
			if e.File == file.Name {
				own = append(own, e)
			}
		}
		if len(own) == 0 {
			continue
		}
		f, d := hclwrite.ParseConfig([]byte(file.Code), file.Name, hcl.InitialPos)
		if d.HasErrors() {
			return nil, fmt.Errorf("cannot parse file for fixes")
		}
		nodes := map[int]*hclwrite.Block{}
		parents := map[int]*hclwrite.Body{}
		inline := map[int]bool{}
		var pair func(*hclsyntax.Body, *hclwrite.Body) error
		pair = func(s *hclsyntax.Body, w *hclwrite.Body) error {
			sb, wb := s.Blocks, w.Blocks()
			if len(sb) != len(wb) {
				return fmt.Errorf("source structure changed during fix generation")
			}
			for j := range sb {
				nodes[sb[j].Range().Start.Byte] = wb[j]
				parents[sb[j].Range().Start.Byte] = w
				inline[sb[j].Range().Start.Byte] = sb[j].OpenBraceRange.Start.Line == sb[j].CloseBraceRange.Start.Line
				if err := pair(sb[j].Body, wb[j].Body()); err != nil {
					return err
				}
			}
			return nil
		}
		if err := pair(p.Bodies[file.Name], f.Body()); err != nil {
			return nil, err
		}
		seen := map[string]string{}
		appended := map[string]bool{}
		for _, e := range own {
			if e.Append != "" {
				if appended[e.Append] {
					continue
				}
				appended[e.Append] = true
				add, d := hclwrite.ParseConfig([]byte(e.Append), file.Name, hcl.InitialPos)
				if d.HasErrors() {
					return nil, fmt.Errorf("generated declaration is invalid")
				}
				f.Body().AppendNewline()
				for _, b := range add.Body().Blocks() {
					f.Body().AppendBlock(b)
				}
				continue
			}
			key := fmt.Sprintf("%d:%s", e.Start, e.Attribute)
			if value, exists := seen[key]; exists {
				if value != e.Value {
					return nil, fmt.Errorf("conflicting fixes require manual review")
				}
				continue
			}
			seen[key] = e.Value
			b := nodes[e.Start]
			if b == nil {
				return nil, fmt.Errorf("cannot locate original block for fix")
			}
			if e.Remove {
				if e.Block {
					parents[e.Start].RemoveBlock(b)
					continue
				}
				b.Body().RemoveAttribute(e.Attribute)
				continue
			}
			if e.Block {
				add, diags := hclwrite.ParseConfig([]byte(e.Value), file.Name, hcl.InitialPos)
				if diags.HasErrors() || len(add.Body().Blocks()) != 1 || add.Body().Blocks()[0].Type() != e.Attribute {
					return nil, fmt.Errorf("invalid generated nested block")
				}
				b.Body().AppendNewline()
				b.Body().AppendBlock(add.Body().Blocks()[0])
				continue
			}
			tokens, err := exprTokens(e.Value)
			if err != nil {
				return nil, err
			}
			if b.Body().GetAttribute(e.Attribute) == nil {
				b.Body().AppendNewline()
			}
			b.Body().SetAttributeRaw(e.Attribute, tokens)
		}
		// hclwrite retains single-line block layout even when adding attributes.
		// Expand inside-out so those edits remain legal HCL without losing tokens.
		positions := make([]int, 0, len(nodes))
		for position := range nodes {
			positions = append(positions, position)
		}
		sort.Sort(sort.Reverse(sort.IntSlice(positions)))
		for _, position := range positions {
			if !inline[position] {
				continue
			}
			body := nodes[position].Body()
			tokens := body.BuildTokens(nil)
			body.Clear()
			body.AppendUnstructuredTokens(append(
				hclwrite.Tokens{&hclwrite.Token{Type: hclsyntax.TokenNewline, Bytes: []byte("\n")}},
				append(tokens, &hclwrite.Token{Type: hclsyntax.TokenNewline, Bytes: []byte("\n")})...,
			))
		}
		file.Code = string(hclwrite.Format(f.Bytes()))
	}
	if _, err := Parse(result); err != nil {
		return nil, fmt.Errorf("generated fixes failed HCL validation: %w", err)
	}
	return result, nil
}

func GenerateFixes(p *Project, policy Policy) (*FixResult, error) {
	c := &Context{p, policy}
	findings := Check(p, policy)
	if len(findings) > 2000 {
		return nil, fmt.Errorf("more than 2000 findings; scan a smaller Terraform project to generate fixes")
	}
	rules := map[string]Rule{}
	for _, rule := range Rules() {
		rules[rule.ID] = rule
	}
	var edits []Edit
	for i := range findings {
		f := &findings[i]
		var r *Resource
		for j := range p.Resources {
			other := &p.Resources[j]
			if other.File == f.File && other.Type+"."+other.Name == f.Resource {
				r = other
				break
			}
		}
		if r == nil && f.Node != nil {
			r = &Resource{File: f.File, Type: f.Node.Type, Name: strings.Join(f.Node.Labels, "."), Line: f.Line, Block: f.Node}
		}
		rule := rules[f.Rule]
		if r == nil || rule.Fix == nil {
			return nil, fmt.Errorf("finding %s has no fix handler", f.Rule)
		}
		own, note := rule.Fix(c, r, *f)
		f.Manual = note
		f.Edits = own
		f.Before = c.Source(f.File)[r.Block.Range().Start.Byte:r.Block.Range().End.Byte]
		if len(own) > 0 {
			preview, err := applyEdits(p, own)
			if err != nil {
				return nil, err
			}
			for _, file := range preview {
				if file.Name != f.File {
					continue
				}
				parsed, d := hclsyntax.ParseConfig([]byte(file.Code), file.Name, hcl.InitialPos)
				if d.HasErrors() {
					return nil, fmt.Errorf("cannot parse fix preview")
				}
				for _, block := range parsed.Body.(*hclsyntax.Body).Blocks {
					if block.Type == r.Block.Type && strings.Join(block.Labels, "\x00") == strings.Join(r.Block.Labels, "\x00") {
						f.After = file.Code[block.Range().Start.Byte:block.Range().End.Byte]
						break
					}
				}
			}
			seen := map[string]bool{}
			for _, e := range own {
				if e.Append != "" && !seen[e.Append] {
					f.After += "\n\n" + string(hclwrite.Format([]byte(e.Append)))
					seen[e.Append] = true
				}
			}
		} else {
			f.After = f.Before
		}
	}
	values := map[string]string{}
	conflicts := map[string]bool{}
	for _, f := range findings {
		for _, e := range f.Edits {
			if e.Append != "" {
				continue
			}
			key := fmt.Sprintf("%s:%d:%s", e.File, e.Start, e.Attribute)
			if value, ok := values[key]; ok && value != e.Value {
				conflicts[key] = true
			}
			values[key] = e.Value
		}
	}
	for i := range findings {
		f := &findings[i]
		conflict := false
		for _, e := range f.Edits {
			if conflicts[fmt.Sprintf("%s:%d:%s", e.File, e.Start, e.Attribute)] {
				conflict = true
			}
		}
		if conflict {
			f.Manual = "This fix overlaps another proposed edit. Review the individual snippets and combine them manually; neither conflicting edit was included in the download."
			f.Edits = nil
			continue
		}
		edits = append(edits, f.Edits...)
	}
	files, err := applyEdits(p, edits)
	if err != nil {
		return nil, err
	}

	fixed, err := Parse(files)
	if err != nil {
		return nil, err
	}
	if err := ConfigureProvider(fixed, p.Provider, policy); err != nil {
		return nil, err
	}
	remaining := Check(fixed, policy)
	markResolved(findings, remaining, fixed)
	return &FixResult{Files: files, OriginalFiles: p.Files, Findings: findings, Remaining: remaining, Summary: Summarize(p, findings), AfterSummary: Summarize(fixed, remaining)}, nil
}

func typeExpression(t cty.Type) string {
	switch {
	case t.Equals(cty.String):
		return "string"
	case t.Equals(cty.Bool):
		return "bool"
	case t.Equals(cty.Number):
		return "number"
	case t.IsListType():
		return "list(" + typeExpression(t.ElementType()) + ")"
	case t.IsSetType():
		return "set(" + typeExpression(t.ElementType()) + ")"
	case t.IsMapType():
		return "map(" + typeExpression(t.ElementType()) + ")"
	case t.IsObjectType():
		attributes := t.AttributeTypes()
		parts := []string{}
		for _, k := range sortedKeys(attributes) {
			parts = append(parts, strconv.Quote(k)+" = "+typeExpression(attributes[k]))
		}
		return "object({" + strings.Join(parts, ",") + "})"
	case t.IsTupleType():
		parts := []string{}
		for _, child := range t.TupleElementTypes() {
			parts = append(parts, typeExpression(child))
		}
		return "tuple([" + strings.Join(parts, ",") + "])"
	}
	return "any"
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
