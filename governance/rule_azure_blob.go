package governance

var AzureBlobRule = Rule{ID: "AZURE-BLOB-PUBLIC", Provider: "azure", Severity: "high"}

func init() { AzureBlobRule.Check = checkAzureBlob; AzureBlobRule.Fix = fixAzureBlob }

func checkAzureBlob(c *Context, r *Resource) []Finding {
	if r.Type != "azurerm_storage_container" {
		return nil
	}
	if r.Block.Body.Attributes["container_access_type"] == nil {
		return nil
	} // The provider default is private.
	value, ok := attribute(r.Block.Body, "container_access_type")
	s, str := text(value)
	if ok && str && s == "private" {
		return nil
	}
	return []Finding{finding(AzureBlobRule, r, "Azure blob container permits anonymous access or its access level cannot be verified.", "container_access_type")}
}
func fixAzureBlob(c *Context, r *Resource, f Finding) ([]Edit, string) {
	return []Edit{set(r, "container_access_type", `"private"`)}, "Anonymous clients will need an approved authenticated access path."
}
