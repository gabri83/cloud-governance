package governance

import (
	"fmt"
	"strings"

	"github.com/hashicorp/hcl/v2/hclsyntax"
)

var S3PublicRule = Rule{ID: "S3-PUBLIC", Severity: "high"}

func init() { S3PublicRule.Check = checkS3Public; S3PublicRule.Fix = fixS3Public }

func fixS3Public(c *Context, r *Resource, f Finding) ([]Edit, string) {
	if strings.HasPrefix(f.Key, "grant:") {
		owner := attributeOwner(r.Block, f.Target)
		if owner == nil {
			return nil, "Identify the public ACL grantee and replace it with an approved canonical user."
		}
		ref, decl, err := variable(c, r, f, "canonical_user", "string", `can(regex("^[a-fA-F0-9]{64}$", INPUT))`, false)
		if err != nil {
			return nil, err.Error()
		}
		return []Edit{decl, setNode(r.File, owner, "type", `"CanonicalUser"`), setNode(r.File, owner, "id", ref),
			{File: r.File, Start: owner.Range().Start.Byte, Attribute: "uri", Remove: true}}, "Supply an approved canonical user ID; the public group grant is removed without inventing a principal."
	}
	if f.Key == "policy" {
		return fixPolicyInput(c, r, f)
	}
	if f.Key == "public-block" {
		if r.Block.Body.Attributes["count"] != nil || r.Block.Body.Attributes["for_each"] != nil {
			return nil, "Add a matching public access block for each resource instance; review count/for_each keys."
		}
		return []Edit{{File: r.File, Append: fmt.Sprintf(`
resource "aws_s3_bucket_public_access_block" "%s" {
%s
  bucket = aws_s3_bucket.%s.id
  block_public_acls = true
  block_public_policy = true
  ignore_public_acls = true
  restrict_public_buckets = true
}
`, helperName(c, r, "aws_s3_bucket_public_access_block"), providerLine(c, r), r.Name)}}, ""
	}
	if f.Key == "acl" {
		return []Edit{set(r, "acl", `"private"`)}, ""
	}
	return []Edit{set(r, f.Key, "true")}, ""
}

func checkS3Public(c *Context, r *Resource) []Finding {
	var out []Finding
	if r.Type == "aws_s3_bucket" {
		blocks := c.Related(r, "aws_s3_bucket_public_access_block", "bucket")
		if len(blocks) == 0 {
			out = append(out, finding(S3PublicRule, r, "S3 bucket has no public access block.", "public-block"))
		}
	}
	if r.Type == "aws_s3_bucket_public_access_block" {
		for _, k := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
			if !boolIs(r.Block.Body, k, true) {
				out = append(out, finding(S3PublicRule, r, "S3 public access protection is disabled or cannot be verified.", k))
			}
		}
	}
	if r.Type == "aws_s3_bucket" || r.Type == "aws_s3_bucket_acl" {
		var grants func(*hclsyntax.Body)
		grants = func(body *hclsyntax.Body) {
			for _, b := range body.Blocks {
				if b.Type == "grant" || b.Type == "grantee" {
					if a := b.Body.Attributes["uri"]; a != nil {
						v, ok := literal(a.Expr)
						uri, isString := text(v)
						if !ok || !isString || strings.HasSuffix(uri, "/AllUsers") || strings.HasSuffix(uri, "/AuthenticatedUsers") {
							f := finding(S3PublicRule, r, "S3 ACL grants public-group access or cannot be verified.", "grant:"+a.Range().String())
							f.Severity, f.Target, f.Line = "critical", a, a.Range().Start.Line
							out = append(out, f)
						}
					}
				}
				grants(b.Body)
			}
		}
		grants(r.Block.Body)
		if a := r.Block.Body.Attributes["acl"]; a != nil {
			v, ok := literal(a.Expr)
			acl, str := text(v)
			if !ok || !str || strings.HasPrefix(acl, "public-") || acl == "authenticated-read" {
				f := finding(S3PublicRule, r, "S3 ACL allows public access or cannot be verified.", "acl")
				f.Severity = "critical"
				f.Target = a
				out = append(out, f)
			}
		}
	}
	if r.Type == "aws_s3_bucket_policy" {
		a := r.Block.Body.Attributes["policy"]
		if a != nil {
			doc, ok := policyDocument(a.Expr)
			if !ok || publicPolicy(doc) {
				f := finding(S3PublicRule, r, "S3 bucket policy allows public access or cannot be verified.", "policy")
				f.Severity = "critical"
				f.Target = a
				f.Manual = "Review the bucket policy and restrict Principal to approved identities; public grants cannot be safely inferred."
				out = append(out, f)
			}
		}
	}
	return out
}

func providerLine(c *Context, r *Resource) string {
	if a := r.Block.Body.Attributes["provider"]; a != nil {
		return "  provider = " + c.Source(r.File)[a.Expr.Range().Start.Byte:a.Expr.Range().End.Byte]
	}
	return ""
}

func helperName(c *Context, r *Resource, kind string) string {
	for suffix := 0; ; suffix++ {
		name := "governance_" + r.Name
		if suffix > 0 {
			name += fmt.Sprintf("_%d", suffix)
		}
		exists := false
		for _, other := range c.Project.Resources {
			if moduleDir(other.File) == moduleDir(r.File) && other.Type == kind && other.Name == name {
				exists = true
				break
			}
		}
		if !exists {
			return name
		}
	}
}

func publicPolicy(value interface{}) bool {
	switch v := value.(type) {
	case map[string]interface{}:
		if v["Effect"] == "Allow" && containsWildcard(v["Principal"]) {
			return true
		}
		for _, child := range v {
			if publicPolicy(child) {
				return true
			}
		}
	case []interface{}:
		for _, child := range v {
			if publicPolicy(child) {
				return true
			}
		}
	}
	return false
}

func containsWildcard(value interface{}) bool {
	switch v := value.(type) {
	case string:
		return v == "*"
	case []interface{}:
		for _, child := range v {
			if containsWildcard(child) {
				return true
			}
		}
	case map[string]interface{}:
		for _, child := range v {
			if containsWildcard(child) {
				return true
			}
		}
	}
	return false
}
