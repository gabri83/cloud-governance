package governance

import (
	"fmt"
	"strings"
)

type UnassessedResource struct {
	File     string `json:"file"`
	Resource string `json:"resource"`
	Provider string `json:"provider"`
	Reason   string `json:"reason"`
}

func ValidateProvider(provider string) error {
	switch provider {
	case "", "auto", "aws", "azure", "google":
		return nil
	}
	return fmt.Errorf("provider must be auto, aws, azure or google")
}

func ResourceProvider(kind string) string {
	for prefix, provider := range map[string]string{"aws_": "aws", "azurerm_": "azure", "google_": "google"} {
		if strings.HasPrefix(kind, prefix) {
			return provider
		}
	}
	if name, _, ok := strings.Cut(kind, "_"); ok {
		return name
	}
	return "unknown"
}

func (p *Project) selected(provider string) bool {
	return p.Provider == "" || p.Provider == "auto" || p.Provider == provider
}

func assessedResource(p *Project, r *Resource) bool {
	provider := ResourceProvider(r.Type)
	if !p.selected(provider) {
		return false
	}
	switch provider {
	case "aws":
		return true
	case "azure", "google":
		return cloudMetadata[r.Type] != "" || cloudSecurityTypes[r.Type]
	}
	return false
}

var cloudMetadata = map[string]string{
	"azurerm_resource_group": "tags", "azurerm_storage_account": "tags", "azurerm_network_security_group": "tags",
	"azurerm_virtual_network": "tags", "azurerm_managed_disk": "tags", "azurerm_linux_virtual_machine": "tags",
	"azurerm_windows_virtual_machine": "tags", "azurerm_mssql_server": "tags", "azurerm_mssql_database": "tags",
	"google_storage_bucket": "labels", "google_compute_instance": "labels", "google_compute_disk": "labels",
}

var cloudSecurityTypes = map[string]bool{
	"azurerm_storage_container": true, "azurerm_network_security_rule": true,
	"google_compute_firewall": true, "google_sql_database_instance": true,
	"google_storage_bucket_iam_member": true, "google_storage_bucket_iam_binding": true, "google_storage_bucket_iam_policy": true,
	"google_project_iam_member": true, "google_project_iam_binding": true, "google_project_iam_policy": true,
}

func ConfigureProvider(p *Project, provider string, policy Policy) error {
	if err := ValidateProvider(provider); err != nil {
		return err
	}
	if provider == "" {
		provider = "auto"
	}
	p.Provider = provider
	p.Policy = policy
	for _, r := range p.Resources {
		if ResourceProvider(r.Type) != "google" || !p.selected("google") {
			continue
		}
		keys := map[string]string{}
		for _, key := range append(append([]string{}, policy.Required...), sortedKeys(policy.Allowed)...) {
			normalized := strings.ToLower(key)
			if !validGoogleLabel(normalized, true) {
				return fmt.Errorf("policy key %q cannot be represented as a Google label", key)
			}
			if original, exists := keys[normalized]; exists && original != key {
				return fmt.Errorf("policy keys %q and %q collide when mapped to Google labels", original, key)
			}
			keys[normalized] = key
		}
		for _, values := range policy.Allowed {
			for _, value := range values {
				if !validGoogleLabel(value, false) {
					return fmt.Errorf("Google label policy values must contain at most 63 lowercase letters, digits, underscores or hyphens")
				}
			}
		}
		break
	}
	return nil
}

func validGoogleLabel(value string, key bool) bool {
	if len(value) > 63 || key && (len(value) == 0 || value[0] < 'a' || value[0] > 'z') {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
