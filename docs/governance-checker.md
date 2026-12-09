# Cloud Governance Checker

A local Go web app and command-line checker, built alongside the existing
Terraformer importer. It uses HashiCorp HCL v2 syntax trees and `hclwrite`, not
regular expressions, to parse and edit Terraform. No Terraform, providers,
modules, provisioners, or uploaded code are executed. The only regular expression
is a credential-format detector.

## Run

Requires Go 1.22 or later:

```sh
go run ./cmd/governance -listen 127.0.0.1:8080
```

Open `http://127.0.0.1:8080`. Choose paste, multi-file upload, or an HTTPS public
GitHub repository root URL. Imports use the default branch and the unauthenticated
GitHub API; rate limits and private repositories produce explicit errors.

The app binds only to loopback and checks Host/Origin to protect local write
actions. It has no remote authentication and must not be reverse-proxied or
exposed as a public service. The UI has no third-party scripts or fonts.

Requests are limited to 100 `.tf` files, 1 MiB per file, 4 MiB total, 1,000 AWS
resources, and 10,000 attributes. Fix generation accepts at most 2,000 findings;
larger inputs must be split. Truncated GitHub trees and Terraform symlinks are
rejected rather than silently scanned incompletely. `.tf.json`, Terraform
state, `.tfvars`, remote modules, and live AWS infrastructure are out of scope.

## Tagging policy

Use the bundled [`tagging-policy.yml`](../governance/tagging-policy.yml), upload a
YAML policy in the UI, or pass `-policy` to the CLI:

```yaml
required_tags:
  - Owner
  - Environment
  - CostCentre
  - Project
allowed_values:
  Environment: [dev, staging, prod]
```

Required tags must be nonempty strings. Allowed values are case-sensitive.
Policies reject unknown fields, duplicates in required tags, empty lists, and
multiple YAML documents. Limits are 64 KiB, 32 required keys, 64 enumerated keys,
and 128 allowed values per key.

Static AWS provider `default_tags` count toward compliance. Resource tags
override provider defaults. Provider aliases and Terraform directory boundaries
are respected. Expressions such as `merge` and `jsonencode` can be evaluated when
all arguments are literal. Dynamic values, inherited external providers, and
runtime input values are not assumed to be safe.

Known AWS configuration-only resources without a `tags` argument are excluded.
Other AWS resources are checked, but automatic tag fixes are limited to the
taggable types declared in `rule_tags.go`, or resources already using `tags`.
Unknown schemas require review instead of blindly adding unsupported arguments.

## Rules

| ID | Severity | Check |
|---|---|---|
| `TAG001` | medium | Required tags, empty values, allowed values, unverified expressions |
| `S3-PUBLIC` | high / critical | Missing or disabled public access blocks; public ACLs and bucket policies |
| `SG-OPEN` | critical | Internet-wide IPv4/IPv6 SSH, RDP or all-port ingress, including standalone rules |
| `S3-ENCRYPTION` | high | Explicit AES256/KMS encryption configuration, inline or related |
| `EBS-ENCRYPTION` | high | Volume and explicit instance/launch-template EBS device encryption |
| `RDS-ENCRYPTION` | high | DB instance and cluster storage encryption |
| `RDS-PUBLIC` | high | Publicly accessible RDS instances |
| `IAM-WILDCARD` | high | Wildcard Action/Resource in JSON, `jsonencode`, inline policies and policy-document data sources |
| `SECRET` | critical | Credential-named literals, AWS key formats, private-key markers and sensitive variable defaults |

JSON policies in heredocs are supported when static. Unresolved policies and
dangerous ingress expressions are findings requiring review. A passing result is
not a provider-schema validation or proof of deploy-time security. Module inputs,
dynamic blocks, inherited AMI/account encryption, indirect local references, and
arbitrary provider semantics are not fully resolved. Explicit S3 ACL public-group
grants, canned ACLs and public bucket policies are checked. Instance root devices
absent from source are not inferred from the AMI.

## Fixes and dashboard

Select any finding to jump to its source line and review its before/after
snippet. **Apply all fixes** downloads a ZIP containing updated files, preserved
relative paths, and `GOVERNANCE-REVIEW.txt`. It never writes to the original input
or applies Terraform.

Fixes update identified syntax-tree attributes and add related configuration.
Existing tags, references and comments are preserved. Single-line blocks are
expanded when necessary. Conflicting edits are excluded from the combined
download, explicitly labeled, and still shown as individual proposals.

Missing owner/project tags, approved CIDRs, credentials, and least-privilege IAM
permissions cannot be invented. Their fixes use uniquely named, typed required
Terraform variables with no defaults, validation where possible, and `sensitive`
for credentials. Supply values through your normal secret/input management.
Runtime-dependent proposals remain findings after rechecking; the UI and PR
description do not claim they are resolved. Existing complex encryption,
unsupported tag schemas, and `count`/`for_each` related-resource configurations
may require manual edits rather than unsafe automatic replacements.

Always review `terraform plan`. EBS/RDS encryption may require replacement or
snapshot migration. Rotate any real credentials that were exposed; deleting a
literal does not revoke it.

The governance score starts at 100. Critical/high/medium/low findings cost
25/15/5/1 points respectively; the sum is divided by the number of AWS resource
declarations (minimum one), rounded up, and the score is floored at zero.
This transparent heuristic is not an AWS compliance certification.
Tag compliance is the percentage of checked resource declarations with no
tagging findings. Configuration-only resources are excluded. With no taggable
resources it is 100% (vacuous compliance). Counts refer to declarations, not
expanded `count` or `for_each` instances. Proposed scores are recalculated from
the generated source, including unresolved findings.

## Pull requests

Set `GITHUB_TOKEN` **only in the server process environment**, using your normal
credential manager. The UI has no token field. The token must have Contents and
Pull requests write permissions for the chosen repository. It is never returned
by the configuration endpoint, embedded in assets/workflows, or included in
diagnostic messages.

After scanning, enter a target GitHub repository URL and click **Create pull
request**. The app verifies existing target files byte-for-byte against scanned
input, creates an atomic tree/commit on a unique `governance/fixes-*` branch, then
opens a draft PR. Paths absent from the target are added as new files. It never
force-pushes or changes the default branch. The description lists addressed
findings, proposals requiring review, remaining findings, and scores before and
after. Known unresolved hardcoded credentials block the commit entirely.

If GitHub fails after branch creation, the error identifies the branch so you
can inspect it before retrying. GitHub API integration tests use a mocked
transport; running tests never creates a real PR.

## CI

```sh
go build -o governance-checker ./cmd/governance
./governance-checker -check ./terraform -policy governance/tagging-policy.yml
./governance-checker -check ./terraform -json
```

Exit codes: `0` no critical findings, `1` critical findings exist, `2` invalid
input, policy or invocation. Lower-severity findings remain visible but do not
fail the build. Parse failures also fail CI rather than producing a false pass.
CLI output includes locations and explanations, never source snippets or secret
literals. The walker skips `.git`, `.terraform`, `vendor` and `node_modules`.

In the UI, download a workflow after scanning; it includes your current policy.
Or generate one from the CLI:

```sh
./governance-checker -workflow \
  -checker-repository gabri83/terraformer \
  -checker-ref <published-reviewed-commit-sha> \
  -policy governance/tagging-policy.yml > cloud-governance.yml
```

Save it as `.github/workflows/cloud-governance.yml` in the Terraform repository.
**First publish the checker code at the specified repository/ref.** The default
`master` is a convenience, not a released binary; an unpublished local branch
cannot be fetched by GitHub Actions. Pin a reviewed commit SHA for reproducibility.
The workflow checks out Terraform and checker source separately, loads the
policy as base64 data, runs on `pull_request` with read-only permissions, and
needs no custom GitHub token. It never uses `pull_request_target`.

This repository's own `governance-checker.yml` workflow runs checker unit tests,
the clean sample, and an assertion that the messy sample exits with critical
findings. It does not treat the repository's intentionally unsafe demo fixtures
as deployable infrastructure.

## Demo and development

Three synthetic projects are available in the UI and
[`governance/samples`](../governance/samples):

- `clean`: tagged through provider defaults, S3 encryption and a public access block.
- `missing-tags`: encrypted EBS with incomplete ownership tags.
- `messy`: public S3, open administrative ports, unencrypted/public RDS, wildcard
  IAM and explicitly fake credentials. Never deploy this sample.

Run the checker independently of Terraformer's cloud-provider SDKs:

```sh
go test -race ./governance ./cmd/governance
go vet ./governance ./cmd/governance
```

Rules live in one `governance/rule_*.go` file each, exporting a `Rule` with `ID`,
`Severity`, `Check` and `Fix` functions. Rules requiring non-resource syntax also
provide `ProjectCheck`. Register new rules in `Rules()` and add positive,
negative and configurable-fix tests. Helpers for source ranges, related
resources, typed input variables and nonconflicting edits are shared.
