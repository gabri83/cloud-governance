package governance

var EBSEncryptionRule = Rule{ID: "EBS-ENCRYPTION", Severity: "high"}

func init() { EBSEncryptionRule.Check = checkEBSEncryption; EBSEncryptionRule.Fix = fixEBSEncryption }

func fixEBSEncryption(_ *Context, r *Resource, f Finding) ([]Edit, string) {
	e := set(r, "encrypted", "true")
	if f.Node != nil {
		e = setNode(r.File, f.Node, "encrypted", "true")
	}
	return []Edit{e}, "Encryption changes can require replacement or snapshot migration; review terraform plan."
}

func checkEBSEncryption(_ *Context, r *Resource) []Finding {
	var out []Finding
	if r.Type == "aws_ebs_volume" && !boolIs(r.Block.Body, "encrypted", true) {
		out = append(out, finding(EBSEncryptionRule, r, "EBS volume encryption is disabled or cannot be verified.", "encrypted"))
	}
	if r.Type == "aws_instance" || r.Type == "aws_launch_template" {
		for _, kind := range []string{"root_block_device", "ebs_block_device", "block_device_mappings"} {
			for _, block := range children(r.Block.Body, kind) {
				nodes := children(block.Body, "ebs")
				if len(nodes) == 0 {
					nodes = append(nodes, block)
				}
				for _, node := range nodes {
					if !boolIs(node.Body, "encrypted", true) {
						f := finding(EBSEncryptionRule, r, "Instance EBS device encryption is disabled or cannot be verified.", node.Range().String())
						f.Node = node
						f.Line = node.TypeRange.Start.Line
						out = append(out, f)
					}
				}
			}
		}
	}
	return out
}
