package governance

import (
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"strings"
)

var AzureIngressRule = Rule{ID: "AZURE-NSG-OPEN", Provider: "azure", Severity: "critical"}

func init() { AzureIngressRule.Check = checkAzureIngress; AzureIngressRule.Fix = fixAzureIngress }

func checkAzureIngress(c *Context, r *Resource) []Finding {
	nodes := children(r.Block.Body, "security_rule")
	if r.Type == "azurerm_network_security_rule" {
		nodes = []*hclsyntax.Block{r.Block}
	} else if r.Type != "azurerm_network_security_group" {
		return nil
	}
	var out []Finding
	for _, node := range nodes {
		direction, _ := attribute(node.Body, "direction")
		d, _ := text(direction)
		access, _ := attribute(node.Body, "access")
		a, _ := text(access)
		if strings.EqualFold(d, "Outbound") || strings.EqualFold(a, "Deny") {
			continue
		}
		protocol, _ := attribute(node.Body, "protocol")
		proto, _ := text(protocol)
		if proto != "" && !strings.EqualFold(proto, "Tcp") && proto != "*" {
			continue
		}
		danger := false
		for _, key := range []string{"destination_port_range", "destination_port_ranges"} {
			if node.Body.Attributes[key] == nil {
				continue
			}
			values, known := stringValues(node.Body, key)
			danger = danger || !known
			for _, value := range values {
				danger = danger || dangerousPort(value)
			}
		}
		if node.Body.Attributes["destination_port_range"] == nil && node.Body.Attributes["destination_port_ranges"] == nil {
			danger = true
		}
		if !danger {
			continue
		}
		open := false
		for _, key := range []string{"source_address_prefix", "source_address_prefixes"} {
			if node.Body.Attributes[key] == nil {
				continue
			}
			values, known := stringValues(node.Body, key)
			open = open || !known || len(values) == 0
			for _, value := range values {
				open = open || value == "*" || strings.EqualFold(value, "Internet") || internetCIDR(value)
			}
		}
		if !open && node.Body.Attributes["source_application_security_group_ids"] != nil {
			continue
		}
		if !open && node.Body.Attributes["source_address_prefix"] == nil && node.Body.Attributes["source_address_prefixes"] == nil {
			open = true
		}
		if open {
			f := finding(AzureIngressRule, r, "Azure inbound rules expose SSH, RDP or all ports to the Internet, or need dynamic-access review.", "ingress")
			f.Node = node
			f.Line = node.TypeRange.Start.Line
			f.ID += ":" + node.Range().String()
			out = append(out, f)
		}
	}
	if r.Type == "azurerm_network_security_group" {
		for _, node := range dynamicBlocks(r.Block.Body, "security_rule") {
			f := finding(AzureIngressRule, r, "Dynamically generated Azure security rules require access review.", "dynamic-security-rule")
			f.Node = node
			f.Line = node.TypeRange.Start.Line
			f.ID += ":" + node.Range().String()
			f.Manual = "Resolve dynamically generated security rules before changing their source ranges."
			out = append(out, f)
		}
	}
	return out
}

func fixAzureIngress(c *Context, r *Resource, f Finding) ([]Edit, string) {
	if f.Manual != "" {
		return nil, f.Manual
	}
	key := "source_address_prefix"
	if f.Node.Body.Attributes["source_address_prefixes"] != nil {
		key = "source_address_prefixes"
	}
	return restrictedCIDRFix(c, r, f, key, key == "source_address_prefixes")
}
