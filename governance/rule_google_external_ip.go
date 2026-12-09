package governance

var GoogleExternalIPRule = Rule{ID: "GCP-EXTERNAL-IP", Provider: "google", Severity: "medium"}

func init() {
	GoogleExternalIPRule.Check = checkGoogleExternalIP
	GoogleExternalIPRule.Fix = fixGoogleExternalIP
}

func checkGoogleExternalIP(c *Context, r *Resource) []Finding {
	if r.Type != "google_compute_instance" {
		return nil
	}
	var out []Finding
	for _, network := range children(r.Block.Body, "network_interface") {
		for _, kind := range []string{"access_config", "ipv6_access_config"} {
			for _, node := range children(network.Body, kind) {
				f := finding(GoogleExternalIPRule, r, "Compute instance has external network access; prefer private connectivity.", kind+node.Range().String())
				f.Node = node
				f.Line = node.TypeRange.Start.Line
				out = append(out, f)
			}
		}
	}
	for _, node := range dynamicBlocks(r.Block.Body, "network_interface") {
		f := finding(GoogleExternalIPRule, r, "Dynamically generated network interfaces require external-IP review.", "dynamic-network")
		f.Node = node
		f.Line = node.TypeRange.Start.Line
		f.Manual = "Resolve dynamic interfaces and remove external access configurations if private-only connectivity is required."
		out = append(out, f)
	}
	for _, network := range children(r.Block.Body, "network_interface") {
		for _, kind := range []string{"access_config", "ipv6_access_config"} {
			for _, node := range dynamicBlocks(network.Body, kind) {
				f := finding(GoogleExternalIPRule, r, "Dynamically generated external access requires review.", kind)
				f.Node = node
				f.Line = node.TypeRange.Start.Line
				f.ID += ":" + node.Range().String()
				f.Manual = "Resolve dynamic external-access configuration manually."
				out = append(out, f)
			}
		}
	}
	return out
}
func fixGoogleExternalIP(c *Context, r *Resource, f Finding) ([]Edit, string) {
	if f.Manual != "" {
		return nil, f.Manual
	}
	return []Edit{{File: r.File, Start: f.Node.Range().Start.Byte, Attribute: "@block", Block: true, Remove: true}}, "Removing external access requires a private administration path, such as IAP or a VPN; review connectivity first."
}
