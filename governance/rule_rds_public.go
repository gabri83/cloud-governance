package governance

var RDSPublicRule = Rule{ID: "RDS-PUBLIC", Severity: "high"}

func init() { RDSPublicRule.Check = checkRDSPublic; RDSPublicRule.Fix = fixRDSPublic }

func fixRDSPublic(_ *Context, r *Resource, _ Finding) ([]Edit, string) {
	return []Edit{set(r, "publicly_accessible", "false")}, "Review application connectivity before removing public access."
}

func checkRDSPublic(_ *Context, r *Resource) []Finding {
	if r.Type != "aws_db_instance" && r.Type != "aws_rds_cluster_instance" {
		return nil
	}
	if r.Block.Body.Attributes["publicly_accessible"] == nil || boolIs(r.Block.Body, "publicly_accessible", false) {
		return nil
	}
	return []Finding{finding(RDSPublicRule, r, "RDS instance is publicly accessible or its accessibility cannot be verified.", "publicly_accessible")}
}
