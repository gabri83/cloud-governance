package governance

import "fmt"

var GoogleSQLRule = Rule{ID: "GCP-SQL-PUBLIC", Provider: "google", Severity: "high"}

func init() { GoogleSQLRule.Check = checkGoogleSQL; GoogleSQLRule.Fix = fixGoogleSQL }

func checkGoogleSQL(c *Context, r *Resource) []Finding {
	if r.Type != "google_sql_database_instance" {
		return nil
	}
	settings := children(r.Block.Body, "settings")
	if len(settings) == 1 {
		ip := children(settings[0].Body, "ip_configuration")
		if len(ip) == 1 && boolIs(ip[0].Body, "ipv4_enabled", false) {
			return nil
		}
	}
	return []Finding{finding(GoogleSQLRule, r, "Cloud SQL public IPv4 is enabled or cannot be verified.", "ipv4_enabled")}
}
func fixGoogleSQL(c *Context, r *Resource, f Finding) ([]Edit, string) {
	settings := children(r.Block.Body, "settings")
	if len(settings) != 1 {
		return nil, "Provide one valid Cloud SQL settings block and a configured private network before disabling public IPv4."
	}
	ips := children(settings[0].Body, "ip_configuration")
	if len(ips) > 1 {
		return nil, "Resolve multiple Cloud SQL ip_configuration blocks manually."
	}
	var edits []Edit
	private := ""
	psc := false
	if len(ips) == 1 {
		configs := children(ips[0].Body, "psc_config")
		if len(configs) > 0 {
			if len(configs) != 1 || !boolIs(configs[0].Body, "psc_enabled", true) {
				return nil, "Resolve the Private Service Connect configuration before changing Cloud SQL connectivity."
			}
			psc = true
		}
	}
	if len(ips) == 0 || ips[0].Body.Attributes["private_network"] == nil && !psc {
		ref, decl, err := variable(c, r, f, "private_network", "string", "length(trimspace(INPUT)) > 0", false)
		if err != nil {
			return nil, err.Error()
		}
		private = ref
		edits = append(edits, decl)
	}
	if len(ips) == 0 {
		edits = append(edits, Edit{File: r.File, Start: settings[0].Range().Start.Byte, Attribute: "ip_configuration", Block: true, Value: fmt.Sprintf("ip_configuration {\n ipv4_enabled = false\n private_network = %s\n}\n", private)})
	} else {
		edits = append(edits, setNode(r.File, ips[0], "ipv4_enabled", "false"))
		if private != "" {
			edits = append(edits, setNode(r.File, ips[0], "private_network", private))
		}
	}
	return edits, "Supply a VPC with private services access and verify private connectivity before disabling public IPv4."
}
