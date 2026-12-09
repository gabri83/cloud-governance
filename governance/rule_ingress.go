package governance

import (
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"net/netip"
)

var OpenIngressRule = Rule{ID: "SG-OPEN", Severity: "critical"}

func init() { OpenIngressRule.Check = checkIngress; OpenIngressRule.Fix = fixIngress }

func fixIngress(c *Context, r *Resource, f Finding) ([]Edit, string) {
	if f.Manual != "" {
		return nil, f.Manual
	}
	var edits []Edit
	for _, key := range []string{"cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"} {
		a := f.Node.Body.Attributes[key]
		if a == nil {
			continue
		}
		typ := "list(string)"
		check := `length(INPUT) > 0 && alltrue([for cidr in INPUT : can(cidrhost(cidr, 0)) && !endswith(cidr, "/0")])`
		if key == "cidr_ipv4" || key == "cidr_ipv6" {
			typ = "string"
			check = `can(cidrhost(INPUT, 0)) && !endswith(INPUT, "/0")`
		}
		ref, decl, err := variable(c, r, f, key, typ, check, false)
		if err != nil {
			return nil, err.Error()
		}
		edits = append(edits, decl, setNode(r.File, f.Node, key, ref))
	}
	return edits, "Supply approved CIDRs in the generated required inputs; review access before applying."
}

func checkIngress(_ *Context, r *Resource) []Finding {
	var bodies []*hclsyntax.Block
	switch r.Type {
	case "aws_security_group":
		bodies = children(r.Block.Body, "ingress")
	case "aws_security_group_rule":
		if value, ok := attribute(r.Block.Body, "type"); ok {
			if s, yes := text(value); yes && s == "egress" {
				return nil
			}
		}
		bodies = []*hclsyntax.Block{r.Block}
	case "aws_vpc_security_group_ingress_rule":
		bodies = []*hclsyntax.Block{r.Block}
	default:
		return nil
	}
	var out []Finding
	for _, block := range bodies {
		open, dynamic := false, false
		for _, key := range []string{"cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"} {
			a := block.Body.Attributes[key]
			if a == nil {
				continue
			}
			v, ok := literal(a.Expr)
			if !ok {
				dynamic = true
				continue
			}
			if s, str := text(v); str {
				open = open || internetCIDR(s)
			} else if v.CanIterateElements() {
				for it := v.ElementIterator(); it.Next(); {
					_, x := it.Element()
					if s, yes := text(x); yes {
						open = open || internetCIDR(s)
					}
				}
			}
		}
		if !open && !dynamic {
			continue
		}
		proto, protoOK := attribute(block.Body, "protocol")
		if r.Type == "aws_vpc_security_group_ingress_rule" {
			proto, protoOK = attribute(block.Body, "ip_protocol")
		}
		protocol, isString := text(proto)
		all := protoOK && isString && protocol == "-1"
		from, fromOK := port(block.Body, "from_port")
		to, toOK := port(block.Body, "to_port")
		tcp := !protoOK || !isString || protocol == "tcp" || protocol == "6"
		danger := all || fromOK && toOK && from == 0 && to >= 65535 || tcp && (!fromOK || !toOK || from <= 22 && to >= 22 || from <= 3389 && to >= 3389)
		if !danger {
			continue
		}
		key := block.Range().String()
		f := finding(OpenIngressRule, r, "Internet-wide ingress exposes SSH, RDP, all ports, or an unresolved port range.", key)
		f.Line = block.TypeRange.Start.Line
		f.Node = block
		if dynamic {
			f.Manual = "Resolve the dynamic CIDR expression and restrict it to approved private networks."
		}
		out = append(out, f)
	}
	return out
}

func internetCIDR(value string) bool {
	prefix, err := netip.ParsePrefix(value)
	return err == nil && prefix.Bits() == 0
}

func port(b *hclsyntax.Body, key string) (int64, bool) {
	v, ok := attribute(b, key)
	if !ok || v.Type() != cty.Number {
		return 0, false
	}
	n, accuracy := v.AsBigFloat().Int64()
	return n, accuracy == 0
}
