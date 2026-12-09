package governance

var GoogleLabelsRule = Rule{ID: "GCP-LABELS", Provider: "google", Severity: "medium"}

func init() { GoogleLabelsRule.Check = checkGoogleLabels; GoogleLabelsRule.Fix = fixGoogleLabels }

func checkGoogleLabels(c *Context, r *Resource) []Finding {
	if cloudMetadata[r.Type] != "labels" {
		return nil
	}
	own, known := metadataValues(r.Block.Body, "labels")
	defaults, defaultsKnown := googleDefaultLabels(c, r)
	return checkMetadataValues(googleContext(c), r, GoogleLabelsRule, own, defaults, known, defaultsKnown, true)
}

func fixGoogleLabels(c *Context, r *Resource, f Finding) ([]Edit, string) {
	return fixMetadata(googleContext(c), r, GoogleLabelsRule, "labels", r.Block, checkGoogleLabels(c, r), true)
}
