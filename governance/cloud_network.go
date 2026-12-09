package governance

import (
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclsyntax"
)

func stringValues(body *hclsyntax.Body, key string) ([]string, bool) {
	value, ok := attribute(body, key)
	if !ok {
		return nil, false
	}
	if s, ok := text(value); ok {
		return []string{s}, true
	}
	if !value.CanIterateElements() {
		return nil, false
	}
	var values []string
	for it := value.ElementIterator(); it.Next(); {
		_, v := it.Element()
		s, ok := text(v)
		if !ok {
			return nil, false
		}
		values = append(values, s)
	}
	return values, true
}

func dangerousPort(value string) bool {
	if value == "*" || value == "" {
		return true
	}
	from, to, rangePort := strings.Cut(value, "-")
	start, err := strconv.Atoi(from)
	if err != nil {
		return true
	}
	end := start
	if rangePort {
		var err error
		end, err = strconv.Atoi(to)
		if err != nil {
			return true
		}
	}
	return start < 0 || end > 65535 || start > end || start <= 22 && end >= 22 || start <= 3389 && end >= 3389 || start == 0 && end == 65535
}

func dynamicBlocks(body *hclsyntax.Body, kind string) []*hclsyntax.Block {
	var out []*hclsyntax.Block
	for _, b := range children(body, "dynamic") {
		if len(b.Labels) == 1 && b.Labels[0] == kind {
			out = append(out, b)
		}
	}
	return out
}

func restrictedCIDRFix(c *Context, r *Resource, f Finding, key string, list bool) ([]Edit, string) {
	typ := "string"
	check := `can(cidrhost(INPUT,0)) && !endswith(INPUT,"/0")`
	if list {
		typ = "list(string)"
		check = `length(INPUT)>0 && alltrue([for cidr in INPUT : can(cidrhost(cidr,0)) && !endswith(cidr,"/0")])`
	}
	ref, decl, err := variable(c, r, f, key, typ, check, false)
	if err != nil {
		return nil, err.Error()
	}
	return []Edit{decl, setNode(r.File, f.Node, key, ref)}, "Supply approved CIDRs. Dynamic network inputs remain unverified; review connectivity before applying."
}
