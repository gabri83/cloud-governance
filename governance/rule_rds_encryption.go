package governance

var RDSEncryptionRule = Rule{ID: "RDS-ENCRYPTION", Severity: "high"}

func init() { RDSEncryptionRule.Check = checkRDSEncryption; RDSEncryptionRule.Fix = fixRDSEncryption }

func fixRDSEncryption(_ *Context, r *Resource, f Finding) ([]Edit, string) {
	if f.Manual != "" {
		return nil, f.Manual
	}
	return []Edit{set(r, "storage_encrypted", "true")}, "Existing RDS databases require snapshot migration or replacement; review terraform plan."
}

func checkRDSEncryption(_ *Context, r *Resource) []Finding {
	if r.Type != "aws_db_instance" && r.Type != "aws_rds_cluster" {
		return nil
	}
	if boolIs(r.Block.Body, "storage_encrypted", true) {
		return nil
	}
	f := finding(RDSEncryptionRule, r, "RDS storage encryption is disabled or cannot be verified.", "storage_encrypted")
	if r.Block.Body.Attributes["replicate_source_db"] != nil || r.Block.Body.Attributes["snapshot_identifier"] != nil {
		f.Manual = "Review snapshot or replica encryption at the source before migrating the database."
	}
	return []Finding{f}
}
