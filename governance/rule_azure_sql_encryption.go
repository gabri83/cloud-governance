package governance

var AzureSQLEncryptionRule = Rule{ID: "AZURE-SQL-ENCRYPTION", Provider: "azure", Severity: "high"}

func init() {
	AzureSQLEncryptionRule.Check = checkAzureSQLEncryption
	AzureSQLEncryptionRule.Fix = fixAzureSQLEncryption
}

func checkAzureSQLEncryption(c *Context, r *Resource) []Finding {
	if r.Type != "azurerm_mssql_database" || r.Block.Body.Attributes["transparent_data_encryption_enabled"] == nil || boolIs(r.Block.Body, "transparent_data_encryption_enabled", true) {
		return nil
	}
	return []Finding{finding(AzureSQLEncryptionRule, r, "Azure SQL transparent data encryption is disabled or cannot be verified.", "transparent_data_encryption_enabled")}
}
func fixAzureSQLEncryption(c *Context, r *Resource, f Finding) ([]Edit, string) {
	return []Edit{set(r, "transparent_data_encryption_enabled", "true")}, "Review the database encryption transition before applying."
}
