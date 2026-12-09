package governance

var GoogleFirewallRule = Rule{ID: "GCP-FIREWALL-OPEN", Provider: "google", Severity: "critical"}

func init() {
	GoogleFirewallRule.Check = checkGoogleFirewall
	GoogleFirewallRule.Fix = fixGoogleFirewall
}

func checkGoogleFirewall(c *Context, r *Resource) []Finding {
	if r.Type != "google_compute_firewall" {
		return nil
	}
	direction, _ := attribute(r.Block.Body, "direction")
	d, _ := text(direction)
	if d == "EGRESS" || boolIs(r.Block.Body, "disabled", true) {
		return nil
	}
	allows := children(r.Block.Body, "allow")
	dynamicAllow := len(dynamicBlocks(r.Block.Body, "allow")) > 0
	if len(allows) == 0 && !dynamicAllow {
		return nil
	}
	open := false
	if r.Block.Body.Attributes["source_ranges"] == nil {
		open = r.Block.Body.Attributes["source_tags"] == nil && r.Block.Body.Attributes["source_service_accounts"] == nil
	} else {
		ranges, known := stringValues(r.Block.Body, "source_ranges")
		open = !known || len(ranges) == 0
		for _, cidr := range ranges {
			open = open || internetCIDR(cidr)
		}
	}
	if !open {
		return nil
	}
	danger := dynamicAllow
	for _, allow := range allows {
		value, known := attribute(allow.Body, "protocol")
		protocol, str := text(value)
		if !known || !str || protocol == "all" {
			danger = true
			continue
		}
		if protocol != "tcp" && protocol != "6" {
			continue
		}
		if allow.Body.Attributes["ports"] == nil {
			danger = true
			continue
		}
		ports, known := stringValues(allow.Body, "ports")
		danger = danger || !known || len(ports) == 0
		for _, port := range ports {
			danger = danger || dangerousPort(port)
		}
	}
	if !danger {
		return nil
	}
	f := finding(GoogleFirewallRule, r, "Google ingress firewall exposes SSH, RDP or all ports to the Internet, or needs dynamic-access review.", "source_ranges")
	f.Node = r.Block
	return []Finding{f}
}
func fixGoogleFirewall(c *Context, r *Resource, f Finding) ([]Edit, string) {
	return restrictedCIDRFix(c, r, f, "source_ranges", true)
}
