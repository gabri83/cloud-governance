package governance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// Syntax paths survive formatting and inserted attributes; source byte ranges do not.
func findingSignature(p *Project, f Finding) (string, string) {
	anchor := f.Key
	var visit func(*hclsyntax.Body, string) bool
	visit = func(body *hclsyntax.Body, prefix string) bool {
		ordinals := map[string]int{}
		for _, b := range body.Blocks {
			labels, _ := json.Marshal(b.Labels)
			kind := b.Type + string(labels)
			position := ordinals[kind]
			ordinals[kind]++
			at := fmt.Sprintf("%s/%s[%d]", prefix, kind, position)
			for key, a := range b.Body.Attributes {
				if f.Target != nil && a == f.Target {
					anchor = at + "/@" + key
					return true
				}
			}
			if f.Target == nil && f.Node == b {
				anchor = at
				return true
			}
			if visit(b.Body, at) {
				return true
			}
		}
		return false
	}
	if body := p.Bodies[f.File]; body != nil && (f.Target != nil || f.Node != nil) {
		visit(body, "")
	}
	data, _ := json.Marshal([]string{f.File, f.Resource, f.Rule, anchor})
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), anchor
}

func markResolved(original, remaining []Finding, fixed *Project) {
	active := map[string]int{}
	for _, f := range remaining {
		active[f.Signature] = f.Line
	}
	locations := map[string]map[string]int{}
	for file, body := range fixed.Bodies {
		lines := map[string]int{}
		var visit func(*hclsyntax.Body, string)
		visit = func(body *hclsyntax.Body, prefix string) {
			ordinals := map[string]int{}
			for _, b := range body.Blocks {
				labels, _ := json.Marshal(b.Labels)
				kind := b.Type + string(labels)
				at := fmt.Sprintf("%s/%s[%d]", prefix, kind, ordinals[kind])
				ordinals[kind]++
				lines[at] = b.TypeRange.Start.Line
				for key, a := range b.Body.Attributes {
					lines[at+"/@"+key] = a.NameRange.Start.Line
				}
				visit(b.Body, at)
			}
		}
		visit(body, "")
		locations[file] = lines
	}
	for i := range original {
		f := &original[i]
		line, present := active[f.Signature]
		f.Resolved = !present
		if !present {
			line = locations[f.File][f.anchor]
			if line == 0 {
				if index := strings.LastIndex(f.anchor, "/@"); index >= 0 {
					line = locations[f.File][f.anchor[:index]]
				}
			}
		}
		if line == 0 {
			for _, r := range fixed.Resources {
				if r.File == f.File && r.Type+"."+r.Name == f.Resource {
					line = r.Line
					break
				}
			}
		}
		f.AppliedLine = line
	}
}
