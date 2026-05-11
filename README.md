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

Install from source with:

```bash
go install github.com/ydah/terrawaive/cmd/terrawaive@latest
```
