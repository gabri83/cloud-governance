package governance

var AzureSQLPublicRule = Rule{ID: "AZURE-SQL-PUBLIC", Provider: "azure", Severity: "high"}

func init() {
	AzureSQLPublicRule.Check = checkAzureSQLPublic
	AzureSQLPublicRule.Fix = fixAzureSQLPublic
}

func checkAzureSQLPublic(c *Context, r *Resource) []Finding {
	if r.Type != "azurerm_mssql_server" || boolIs(r.Block.Body, "public_network_access_enabled", false) {
		return nil
	}
	return []Finding{finding(AzureSQLPublicRule, r, "Azure SQL public network access is enabled or cannot be verified.", "public_network_access_enabled")}
}
func fixAzureSQLPublic(c *Context, r *Resource, f Finding) ([]Edit, string) {
	return []Edit{set(r, "public_network_access_enabled", "false")}, "Configure and verify private endpoints before disabling public SQL connectivity."
}
