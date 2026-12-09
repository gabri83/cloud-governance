package governance

import (
	"fmt"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

var S3EncryptionRule = Rule{ID: "S3-ENCRYPTION", Severity: "high"}

func init() { S3EncryptionRule.Check = checkS3Encryption; S3EncryptionRule.Fix = fixS3Encryption }

func fixS3Encryption(c *Context, r *Resource, f Finding) ([]Edit, string) {
	if f.Node != nil {
		algorithm := `"AES256"`
		if f.Node.Body.Attributes["kms_master_key_id"] != nil {
			algorithm = `"aws:kms"`
		}
		return []Edit{setNode(f.Node.Range().Filename, f.Node, "sse_algorithm", algorithm)}, "Review the selected algorithm and KMS key requirements before deploying."
	}
	if f.Manual != "" {
		return nil, f.Manual
	}
	if r.Block.Body.Attributes["count"] != nil || r.Block.Body.Attributes["for_each"] != nil {
		return nil, "Add matching encryption configuration for each count/for_each instance."
	}
	return []Edit{{File: r.File, Append: fmt.Sprintf(`
resource "aws_s3_bucket_server_side_encryption_configuration" "%s" {
%s
  bucket = aws_s3_bucket.%s.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
`, helperName(c, r, "aws_s3_bucket_server_side_encryption_configuration"), providerLine(c, r), r.Name)}}, ""
}

func checkS3Encryption(c *Context, r *Resource) []Finding {
	if r.Type != "aws_s3_bucket" {
		return nil
	}
	var bodies []*hclsyntax.Body
	for _, b := range children(r.Block.Body, "server_side_encryption_configuration") {
		bodies = append(bodies, b.Body)
	}
	for _, related := range c.Related(r, "aws_s3_bucket_server_side_encryption_configuration", "bucket") {
		bodies = append(bodies, related.Block.Body)
	}
	var defaultsNode *hclsyntax.Block
	for _, body := range bodies {
		for _, rule := range children(body, "rule") {
			for _, defaults := range children(rule.Body, "apply_server_side_encryption_by_default") {
				defaultsNode = defaults
				v, ok := attribute(defaults.Body, "sse_algorithm")
				s, str := text(v)
				if ok && str && (s == "AES256" || s == "aws:kms" || s == "aws:kms:dsse") {
					return nil
				}
			}
		}
	}
	f := finding(S3EncryptionRule, r, "S3 bucket has no verifiable server-side encryption configuration.", "encryption")
	if defaultsNode != nil {
		for i := range c.Project.Resources {
			owner := &c.Project.Resources[i]
			if owner.File == defaultsNode.Range().Filename && owner.Block.Range().Start.Byte <= defaultsNode.Range().Start.Byte && owner.Block.Range().End.Byte >= defaultsNode.Range().End.Byte {
				f = finding(S3EncryptionRule, owner, "S3 encryption algorithm is invalid or cannot be verified.", "encryption")
				f.Line = defaultsNode.TypeRange.Start.Line
				break
			}
		}
	}
	f.Node = defaultsNode
	if len(bodies) > 0 {
		f.Manual = "Review the existing encryption configuration; its algorithm cannot be verified."
	}
	return []Finding{f}
}
