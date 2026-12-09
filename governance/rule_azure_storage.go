package governance

var AzureStorageRule = Rule{ID: "AZURE-STORAGE", Provider: "azure", Severity: "high"}

func init() { AzureStorageRule.Check = checkAzureStorage; AzureStorageRule.Fix = fixAzureStorage }

func checkAzureStorage(c *Context, r *Resource) []Finding {
	if r.Type != "azurerm_storage_account" {
		return nil
	}
	var out []Finding
	https := "https_traffic_only_enabled"
	if r.Block.Body.Attributes["enable_https_traffic_only"] != nil && r.Block.Body.Attributes[https] == nil {
		https = "enable_https_traffic_only"
	}
	if r.Block.Body.Attributes[https] != nil && !boolIs(r.Block.Body, https, true) {
		out = append(out, finding(AzureStorageRule, r, "Azure storage permits HTTP traffic or its HTTPS requirement cannot be verified.", https))
	}
	if r.Block.Body.Attributes["min_tls_version"] != nil {
		value, ok := attribute(r.Block.Body, "min_tls_version")
		s, str := text(value)
		if !ok || !str || (s != "TLS1_2" && s != "TLS1_3") {
			out = append(out, finding(AzureStorageRule, r, "Azure storage allows an outdated TLS version or needs TLS review.", "min_tls_version"))
		}
	}
	if !boolIs(r.Block.Body, "allow_nested_items_to_be_public", false) {
		out = append(out, finding(AzureStorageRule, r, "Azure storage does not explicitly prevent public access to nested blobs and containers.", "allow_nested_items_to_be_public"))
	}
	return out
}

func fixAzureStorage(c *Context, r *Resource, f Finding) ([]Edit, string) {
	value := "true"
	if f.Key == "allow_nested_items_to_be_public" {
		value = "false"
	}
	if f.Key == "min_tls_version" {
		value = `"TLS1_2"`
	}
	return []Edit{set(r, f.Key, value)}, "Review existing clients and public-content requirements before enforcing private HTTPS-only storage."
}
