# TerraWaive

TerraWaive audits Terraform scanner waiver and ignore annotations across Checkov, tfsec, Trivy, TFLint, and custom `waiver:` metadata comments.

## Usage

```bash
go build -o bin/terrawaive ./cmd/terrawaive
bin/terrawaive scan --repo . --format json,markdown,sarif,csv --out out/report.json
bin/terrawaive scan --repo . --scanner-result checkov.sarif --strict-stale
bin/terrawaive scan --repo . --fail-on parse_failed
bin/terrawaive inventory --repo . --format csv > waivers.csv
bin/terrawaive validate-metadata --repo .
bin/terrawaive diff --base-ref origin/main --head-ref HEAD --format markdown,json --out out
bin/terrawaive render-pr-comment --report out/report.json
bin/terrawaive comment-pr --report out/report.json --pr 123
bin/terrawaive serve --report out/report.json --port 3000
```

The npm entrypoints `terrawaive` and `tf-waive` are thin wrappers only. The implementation is Go. They use `bin/terrawaive` when built and fall back to `go run ./cmd/terrawaive`.

## Implemented MVP

- File discovery for Terraform files, `.trivyignore`, `.trivyignore.yaml`, `.trivyignore.yml`, and `.tflint.hcl`.
- Parsers for Checkov inline skip, tfsec inline ignore, Trivy ignore files, Trivy inline ignore, TFLint annotations, and custom `waiver:` metadata.
- Terraform block mapping for resource/module/data/variable/output scope inference using HashiCorp HCL with a line-based fallback for malformed files.
- Metadata enrichment from inline metadata, ownership rules, CODEOWNERS, and rule metadata files.
- Policy checks for required fields, expired exceptions, TTL, broad scope, duplicates, owner allow-list, and ticket format.
- JSON, Markdown, CSV, and SARIF reports.
- Git ref diff mode using stable fingerprints for added/removed/modified exceptions.
- Optional scanner result matching with `--scanner-result` and `--strict-stale`.
- GitHub PR comments through `comment-pr` and reusable CI/pre-commit samples in `docs/examples/`.
- Optional local dashboard/API through `serve`.
