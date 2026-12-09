package governance

var GoogleStorageRule = Rule{ID: "GCP-STORAGE", Provider: "google", Severity: "high"}

func init() { GoogleStorageRule.Check = checkGoogleStorage; GoogleStorageRule.Fix = fixGoogleStorage }

func checkGoogleStorage(c *Context, r *Resource) []Finding {
	if r.Type != "google_storage_bucket" {
		return nil
	}
	var out []Finding
	value, ok := attribute(r.Block.Body, "public_access_prevention")
	s, str := text(value)
	if !ok || !str || s != "enforced" {
		out = append(out, finding(GoogleStorageRule, r, "Google Cloud Storage does not explicitly enforce public access prevention.", "public_access_prevention"))
	}
	if !boolIs(r.Block.Body, "uniform_bucket_level_access", true) {
		f := finding(GoogleStorageRule, r, "Google Cloud Storage permits object ACLs or its uniform-access setting cannot be verified.", "uniform_bucket_level_access")
		f.Severity = "medium"
		out = append(out, f)
	}
	return out
}
func fixGoogleStorage(c *Context, r *Resource, f Finding) ([]Edit, string) {
	value := "true"
	if f.Key == "public_access_prevention" {
		value = `"enforced"`
	}
	return []Edit{set(r, f.Key, value)}, "Public access prevention and uniform access can change website and object-ACL access. Review existing consumers."
}
