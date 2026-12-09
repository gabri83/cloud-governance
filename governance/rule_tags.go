package governance

import (
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

var TaggingRule = Rule{ID: "TAG001", Severity: "medium"}

func init() { TaggingRule.Check = checkTags; TaggingRule.Fix = fixTags }

func moduleDir(file string) string { return path.Dir(file) }

func fixTags(c *Context, r *Resource, f Finding) ([]Edit, string) {
	if !taggable[r.Type] && r.Block.Body.Attributes["tags"] == nil {
		return nil, "This resource type is not in the supported tagging schema; confirm AWS supports tags before editing."
	}
	return fixMetadata(c, r, TaggingRule, "tags", r.Block, checkTags(c, r), false)
}

func fixMetadata(c *Context, r *Resource, rule Rule, field string, node *hclsyntax.Block, issues []Finding, google bool) ([]Edit, string) {
	if node == nil {
		return nil, "Add the required provider configuration block before editing its metadata."
	}
	// All findings for one resource share this edit, so missing tags never overwrite one another.
	var declarations []Edit
	replacements := map[string]string{}
	for _, issue := range issues {
		validation := "length(trimspace(INPUT)) > 0"
		if google {
			validation = `can(regex("^[a-z0-9_-]{1,63}$", INPUT))`
		}
		if allowed := c.Policy.Allowed[issue.Key]; len(allowed) > 0 {
			values := make([]string, len(allowed))
			for i, v := range allowed {
				values[i] = strconv.Quote(v)
			}
			validation = "contains([" + strings.Join(values, ",") + "], INPUT)"
		}
		ref, decl, err := variable(c, r, issue, issue.Key, "string", validation, false)
		if err != nil {
			return nil, err.Error()
		}
		replacements[issue.Key] = ref
		declarations = append(declarations, decl)
	}
	values := []string{}
	for _, key := range sortedKeys(replacements) {
		values = append(values, strconv.Quote(key)+" = "+replacements[key])
	}
	value := "{" + strings.Join(values, ",") + "}"
	if a := node.Body.Attributes[field]; a != nil {
		original := c.Source(r.File)[a.Expr.Range().Start.Byte:a.Expr.Range().End.Byte]
		value = "merge(" + original + ", " + value + ")"
	}
	return append(declarations, setNode(r.File, node, field, value)), "Supply the generated required metadata inputs; their runtime values still need review."
}

var taggable = map[string]bool{
	"aws_s3_bucket": true, "aws_ebs_volume": true, "aws_db_instance": true, "aws_rds_cluster": true,
	"aws_rds_cluster_instance": true, "aws_instance": true, "aws_launch_template": true, "aws_security_group": true,
	"aws_vpc_security_group_ingress_rule": true, "aws_vpc_security_group_egress_rule": true,
	"aws_iam_policy": true, "aws_iam_role": true, "aws_iam_user": true, "aws_vpc": true, "aws_subnet": true,
	"aws_lambda_function": true, "aws_dynamodb_table": true, "aws_kms_key": true, "aws_eip": true,
	"aws_route_table": true, "aws_internet_gateway": true, "aws_nat_gateway": true, "aws_lb": true,
}

// These AWS configuration resources do not expose a tags argument.
var untaggable = map[string]bool{
	"aws_s3_bucket_public_access_block": true, "aws_s3_bucket_server_side_encryption_configuration": true,
	"aws_s3_bucket_acl": true, "aws_s3_bucket_policy": true, "aws_s3_bucket_versioning": true,
	"aws_security_group_rule": true, "aws_iam_policy_attachment": true, "aws_iam_role_policy_attachment": true,
	"aws_iam_user_policy_attachment": true, "aws_iam_role_policy": true, "aws_iam_user_policy": true,
	"aws_iam_group_policy": true, "aws_iam_access_key": true,
}

func tagValues(body *hclsyntax.Body) (map[string]cty.Value, bool) {
	a := body.Attributes["tags"]
	if a == nil {
		return map[string]cty.Value{}, true
	}
	v, ok := literal(a.Expr)
	if !ok || !(v.Type().IsObjectType() || v.Type().IsMapType()) {
		return nil, false
	}
	return v.AsValueMap(), true
}

func (c *Context) defaultTags(r *Resource) (map[string]cty.Value, bool) {
	alias := ""
	if a := r.Block.Body.Attributes["provider"]; a != nil {
		t, d := hcl.AbsTraversalForExpr(a.Expr)
		if d.HasErrors() || len(t) != 2 {
			return nil, false
		}
		root, rootOK := t[0].(hcl.TraverseRoot)
		attr, attrOK := t[1].(hcl.TraverseAttr)
		if !rootOK || !attrOK || root.Name != "aws" {
			return nil, false
		}
		alias = attr.Name
	}
	for name, body := range c.Project.Bodies {
		if path.Dir(name) != path.Dir(r.File) {
			continue
		}
		for _, b := range body.Blocks {
			if b.Type != "provider" || len(b.Labels) != 1 || b.Labels[0] != "aws" {
				continue
			}
			providerAlias := ""
			if a := b.Body.Attributes["alias"]; a != nil {
				v, ok := literal(a.Expr)
				if !ok {
					continue
				}
				providerAlias, ok = text(v)
				if !ok {
					continue
				}
			}
			if providerAlias != alias {
				continue
			}
			defaults := children(b.Body, "default_tags")
			if len(defaults) == 0 {
				return map[string]cty.Value{}, true
			}
			return tagValues(defaults[0].Body)
		}
	}
	// Child modules can inherit provider defaults, which are outside this source scope.
	return map[string]cty.Value{}, alias == ""
}

func checkTags(c *Context, r *Resource) []Finding {
	if untaggable[r.Type] {
		return nil
	}
	defaults, defaultsKnown := c.defaultTags(r)
	own, ownKnown := tagValues(r.Block.Body)
	return checkMetadataValues(c, r, TaggingRule, own, defaults, ownKnown, defaultsKnown, false)
}

func checkMetadataValues(c *Context, r *Resource, rule Rule, own, defaults map[string]cty.Value, ownKnown, defaultsKnown, google bool) []Finding {
	out := []Finding{}
	keys := append([]string(nil), c.Policy.Required...)
	for k := range c.Policy.Allowed {
		found := false
		for _, required := range keys {
			if required == k {
				found = true
			}
		}
		if !found {
			keys = append(keys, k)
		}
	}
	for _, key := range keys {
		v, exists := own[key]
		if !exists {
			v, exists = defaults[key]
		}
		value, isString := text(v)
		required := false
		for _, k := range c.Policy.Required {
			if k == key {
				required = true
			}
		}
		message := ""
		if !ownKnown || !exists && !defaultsKnown {
			message = fmt.Sprintf("Tag %s uses a dynamic expression and needs review.", key)
		} else if !exists || isString && strings.TrimSpace(value) == "" {
			if required {
				message = fmt.Sprintf("Required tag %s is missing or empty.", key)
			}
		} else if !isString {
			message = fmt.Sprintf("Tag %s must have a string value.", key)
		} else if google && !validGoogleLabel(value, false) {
			message = fmt.Sprintf("Google label %s must use at most 63 lowercase letters, digits, underscores or hyphens.", key)
		} else if allowed := c.Policy.Allowed[key]; len(allowed) > 0 {
			valid := false
			for _, a := range allowed {
				if value == a {
					valid = true
				}
			}
			if !valid {
				message = fmt.Sprintf("Tag %s must be one of: %s.", key, strings.Join(allowed, ", "))
			}
		}
		if message != "" {
			f := finding(rule, r, message, key)
			if !ownKnown || !defaultsKnown {
				f.Manual = "Resolve dynamic tags and provider defaults before changing them."
			}
			out = append(out, f)
		}
	}
	return out
}
