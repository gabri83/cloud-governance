package governance

import (
	"encoding/json"
	"strings"
)

var GoogleIAMRule = Rule{ID: "GCP-IAM", Provider: "google", Severity: "high"}

func init() { GoogleIAMRule.Check = checkGoogleIAM; GoogleIAMRule.Fix = fixGoogleIAM }

func googleIAMType(kind string) bool {
	return (strings.HasPrefix(kind, "google_project_iam_") || strings.HasPrefix(kind, "google_storage_bucket_iam_")) && cloudSecurityTypes[kind]
}
func publicPrincipal(value string) bool {
	return value == "allUsers" || value == "allAuthenticatedUsers"
}
func broadRole(value string) bool { return value == "roles/owner" || value == "roles/editor" }
func unsafePolicy(value interface{}) bool {
	switch v := value.(type) {
	case string:
		return publicPrincipal(v) || broadRole(v)
	case []interface{}:
		for _, child := range v {
			if unsafePolicy(child) {
				return true
			}
		}
	case map[string]interface{}:
		for _, child := range v {
			if unsafePolicy(child) {
				return true
			}
		}
	}
	return false
}
func checkGoogleIAM(c *Context, r *Resource) []Finding {
	if !googleIAMType(r.Type) {
		return nil
	}
	var out []Finding
	for _, key := range []string{"member", "members", "role", "policy_data"} {
		a := r.Block.Body.Attributes[key]
		if a == nil {
			continue
		}
		values, known := stringValues(r.Block.Body, key)
		unsafe := !known
		for _, value := range values {
			if key == "policy_data" {
				var policy interface{}
				if json.Unmarshal([]byte(value), &policy) != nil || unsafePolicy(policy) {
					unsafe = true
				}
			} else if publicPrincipal(value) || key == "role" && broadRole(value) {
				unsafe = true
			}
		}
		if !unsafe {
			continue
		}
		f := finding(GoogleIAMRule, r, "Google IAM grants public or broad administrative access, or its permissions need dynamic review.", key)
		f.Target = a
		if key == "member" || key == "members" || key == "policy_data" {
			f.Severity = "critical"
		}
		out = append(out, f)
	}
	return out
}
func fixGoogleIAM(c *Context, r *Resource, f Finding) ([]Edit, string) {
	if f.Key == "policy_data" {
		return fixPolicyInput(c, r, f)
	}
	if f.Key == "members" {
		values, known := stringValues(r.Block.Body, f.Key)
		var retained []string
		for _, value := range values {
			if !publicPrincipal(value) {
				retained = append(retained, value)
			}
		}
		if known && len(retained) > 0 {
			value, _ := json.Marshal(retained)
			return []Edit{set(r, f.Key, string(value))}, "Public principals were removed; review the retained principals."
		}
	}
	typ, validation := "string", `length(trimspace(INPUT)) > 0 && !contains(["allUsers","allAuthenticatedUsers","roles/owner","roles/editor"],INPUT)`
	if f.Key == "members" {
		typ = "list(string)"
		validation = `length(INPUT)>0 && alltrue([for member in INPUT : length(trimspace(member))>0 && !contains(["allUsers","allAuthenticatedUsers"],member)])`
	}
	ref, decl, err := variable(c, r, f, "approved_"+f.Key, typ, validation, false)
	if err != nil {
		return nil, err.Error()
	}
	return []Edit{decl, set(r, f.Key, ref)}, "Supply reviewed principals or a least-privilege role. Dynamic IAM inputs remain unverified."
}
