# Cloud Governance Checker

<!-- impeccable:product-schema 1 -->

## Platform

web

## Product Purpose

Inspect Terraform source for tagging and security findings, review proposed fixes,
and recheck corrected files before downloading them or sending them for review.

## Capabilities and Constraints

- Accept pasted HCL, uploaded `.tf` files, or a public GitHub repository.
- Support automatic detection and explicit AWS, Azure, and Google Cloud scope.
- Load tagging policies from YAML. Security checks currently use built-in rules.
- Keep findings, source locations, proposed changes, coverage, and scores together.
- Mark unsupported resources as Not assessed, not passed.
- Preserve the separate Terraformer workflow for importing existing infrastructure.
- Scanning does not execute Terraform. Imports use server-side cloud credentials.
- Keep GitHub tokens in the server environment, never in the browser.

## Brand Commitments

The product remains Cloud Governance Checker. The user requested an Apple-inspired
interface. Use familiar desktop-app conventions without Apple branding or implied
affiliation.

## Evidence on Hand

The working application and synthetic AWS, Azure, and Google Cloud samples are in
`governance/`. No customer claims, cloud-deployment guarantees, or live-import
results are implied by the interface.
