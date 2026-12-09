package governance

var AzureTagsRule = Rule{ID: "AZURE-TAGS", Provider: "azure", Severity: "medium"}

func init() { AzureTagsRule.Check = checkAzureTags; AzureTagsRule.Fix = fixAzureTags }

func checkAzureTags(c *Context, r *Resource) []Finding {
	if cloudMetadata[r.Type] != "tags" {
		return nil
	}
	own, known := metadataValues(r.Block.Body, "tags")
	return checkMetadataValues(c, r, AzureTagsRule, own, nil, known, true, false)
}

func fixAzureTags(c *Context, r *Resource, f Finding) ([]Edit, string) {
	return fixMetadata(c, r, AzureTagsRule, "tags", r.Block, checkAzureTags(c, r), false)
}
