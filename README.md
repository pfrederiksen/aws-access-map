![aws-access-map](docs/images/header.png)

# aws-access-map

**Instant "who can reach this?" mapping for AWS resources.**

`aws-access-map` is a local-first CLI that collects IAM and resource policies from your AWS account (or organization), builds an in-memory access graph, and answers questions like who can perform an action on a resource—including role-assumption chains, SCPs, permission boundaries, conditions, and NotAction/NotResource logic. One command, one answer, no UI required.

✅ **100% free** • ⚡ **3 second queries** • 🔒 **Local & private** • 📖 **Open source**

---

📚 **Documentation**: [Examples](docs/usage/EXAMPLES.md) · [Usage Guide](docs/usage/USAGE.md) · [Permissions](docs/usage/PERMISSIONS.md) · [Cost](docs/usage/COST.md) · [Architecture](docs/development/ARCHITECTURE.md) · [Testing](docs/development/TESTING.md) · [Releasing](docs/development/RELEASING.md) · [Docs index](docs/README.md)

---

## Why This Exists

You're debugging permissions at 2am. A contractor leaves tomorrow. Security audit Friday. You need to know **right now**:

- "Who has admin access to our AWS account?"
- "Can this Lambda role access our production database?"
- "Which services can decrypt our KMS key?"

**aws-access-map solves this:** CLI-first, fast, open-source. Answers in seconds.

## What It Does

```bash
# Who has god-mode access?
aws-access-map who-can "*" --action "*"

# Can this role access the database?
aws-access-map path \
  --from arn:aws:iam::ACCOUNT:role/Lambda \
  --to arn:aws:rds:...:db/prod \
  --action rds:Connect

# Collect from entire organization (multi-account)
aws-access-map collect --all-accounts

# Scan for high-risk access patterns
aws-access-map report --high-risk
```

**Handles the AWS IAM policy evaluation model:**

- ✅ **NotAction/NotResource** — inverse policy logic
- ✅ Service Control Policies (SCPs) — organization-level
- ✅ Permission boundaries — principal-level constraints
- ✅ Session policies — temporary session constraints
- ✅ Identity & resource policies
- ✅ IAM groups — membership inheritance
- ✅ Condition evaluation (22 operators: String, Bool, IP, Numeric, Date, ARN)
- ✅ Multi-account via AWS Organizations
- ✅ Incremental caching on `collect` — faster re-collection for large accounts
- ✅ Policy simulation — test local policy files without AWS

**Security analysis via `report` (13 pattern detectors):**

- Admin access, public exposure, cross-account access
- Overly permissive S3 / Lambda roles, sensitive actions
- Direct user policy attachments (CIS 1.16), privilege escalation paths
- Missing MFA for privileged users, broad network access
- Wildcard resource policies, cross-region access, missing resource policies

## Installation

Supported install methods (configured in this repo / GoReleaser):

### Homebrew (macOS/Linux) — recommended

```bash
brew tap pfrederiksen/tap
brew install pfrederiksen/tap/aws-access-map
```

### Go install

Requires [Go 1.23+](https://go.dev/dl/):

```bash
go install github.com/pfrederiksen/aws-access-map/cmd/aws-access-map@latest
```

Ensure `$(go env GOPATH)/bin` is on your `PATH`.

### Pre-built binaries

Download platform archives from [GitHub Releases](https://github.com/pfrederiksen/aws-access-map/releases) (Linux/macOS/Windows; amd64 and arm64 where applicable). Archives include `LICENSE` and `README.md`; checksums are in `checksums.txt`.

### From source

```bash
git clone https://github.com/pfrederiksen/aws-access-map
cd aws-access-map
make build
./build/aws-access-map version
./build/aws-access-map --help
```

`make install` installs into `$(go env GOPATH)/bin`.

## Quick Start

**Prerequisites:** AWS credentials via the standard AWS SDK for Go v2 chain (environment variables such as `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_PROFILE` / `AWS_REGION`, shared config in `~/.aws/credentials` and `~/.aws/config`, or an instance/task role).

```bash
# 1. Collect IAM + resource policy data (writes aws-access-data.json; caches under ~/.aws-access-map/cache/)
aws-access-map collect

# 2. Find who has admin access (live query — collects from AWS, then evaluates)
aws-access-map who-can "*" --action "*"

# 3. Check if a role can access S3
aws-access-map path \
  --from arn:aws:iam::123456789012:role/MyRole \
  --to arn:aws:s3:::my-bucket/* \
  --action s3:GetObject

# 4. Offline / CI: query a previously collected file (no AWS calls)
aws-access-map simulate who-can "*" --action "*" --data aws-access-data.json
```

**See [EXAMPLES.md](docs/usage/EXAMPLES.md)** for real-world scenarios (offboarding, debugging, audits, incident response).

## Core Commands

### `collect` — fetch IAM data

```bash
# Single account (uses cache when valid; default output: aws-access-data.json)
aws-access-map collect

# Custom output path
aws-access-map collect --output prod-account.json

# Organization-wide (all accounts; SCPs collected automatically)
aws-access-map collect --all-accounts

# Custom cross-account role (with --all-accounts)
aws-access-map collect --all-accounts --role-name CustomAuditRole

# Force fresh data (bypass cache)
aws-access-map collect --no-cache

# Include Service Control Policies (single-account)
aws-access-map collect --include-scps

# Incremental collection (delta vs previous cache; large accounts)
aws-access-map collect --incremental
```

| Flag | Default | Description |
|------|---------|-------------|
| `--output`, `-o` | `aws-access-data.json` | Output file for collected JSON |
| `--include-scps` | `false` | Collect SCPs (needs Organizations access) |
| `--all-accounts` | `false` | Collect from every account in the org |
| `--role-name` | `OrganizationAccountAccessRole` | Role assumed in member accounts |
| `--incremental` | `false` | Delta collection against previous cache |

**Caching (single-account `collect` only):** data is stored under `~/.aws-access-map/cache/` with a default TTL of **24h**. Use `--cache` to require a valid cache (fail if missing/stale), `--no-cache` to always fetch fresh, or `--cache-ttl` (e.g. `12h`, `30m`) to change expiration. Caching is **not** supported with `--all-accounts`.

### `who-can` — find principals with access

```bash
# Find admins
aws-access-map who-can "*" --action "*"

# Find who can read an S3 bucket
aws-access-map who-can "arn:aws:s3:::my-bucket/*" --action "s3:GetObject"

# With condition context (IP, MFA, etc.)
aws-access-map who-can "*" --action "*" \
  --source-ip "203.0.113.50" \
  --mfa
```

`--action` is required. Live `who-can` / `path` / `report` collect from AWS on each run; use `simulate` with `--data` to query a saved collection file offline.

### `path` — discover access paths

```bash
aws-access-map path \
  --from arn:aws:iam::123456789012:role/AppRole \
  --to arn:aws:s3:::sensitive-bucket/* \
  --action s3:GetObject
```

`--from`, `--to`, and `--action` are required. Discovers direct access and role-assumption chains via BFS (up to **5** hops, up to **10** paths).

### `report` — security analysis

```bash
# All findings
aws-access-map report

# High/critical only
aws-access-map report --high-risk

# Optional account label + machine-readable output
aws-access-map report --account 123456789012 --format json
```

Runs the 13 high-risk pattern detectors listed above. `--high-risk` keeps only `CRITICAL` and `HIGH` severity findings.

### `simulate` — local policy testing (no AWS credentials)

```bash
# who-can against a local collection file
aws-access-map simulate who-can "arn:aws:s3:::bucket/*" \
  --action s3:GetObject \
  --data local-policies.json

# Compare before/after policy sets
aws-access-map simulate diff \
  --before current.json \
  --after proposed.json \
  --action "*"

# Test adding a policy to a principal
aws-access-map simulate test \
  --data current.json \
  --add-policy new-policy.json \
  --principal arn:aws:iam::123456789012:role/MyRole

# Validate for security issues (exits 1 if issues found — useful in CI)
aws-access-map simulate validate --data policies.json
```

Generate input files with `aws-access-map collect -o policies.json`.

### `cache` — manage cached data

```bash
aws-access-map cache info --account 123456789012
aws-access-map cache clear --account 123456789012
aws-access-map cache clear   # clear all accounts
```

### `version`

```bash
aws-access-map version
```

**See [docs/usage/USAGE.md](docs/usage/USAGE.md)** for the complete command reference.

## Configuration

### Global flags

These apply to all commands:

| Flag | Default | Description |
|------|---------|-------------|
| `--profile` | (SDK default) | AWS shared-config profile |
| `--region` | (profile / SDK default) | AWS region |
| `--format` | `text` | Output format: `text` or `json` |
| `--debug` | `false` | Verbose / debug logging |
| `--cache` | `false` | Force use of cached collect data (fail if missing/stale) |
| `--no-cache` | `false` | Bypass cache on collect |
| `--cache-ttl` | `24h` | Cache time-to-live |
| `--source-ip` | | Source IP for condition evaluation |
| `--mfa` | `false` | Assume MFA is present for condition evaluation |
| `--org-id` | | Principal org ID (`aws:PrincipalOrgID`) |
| `--principal-arn` | | Principal ARN for condition evaluation |

`--cache` and `--no-cache` are mutually exclusive.

### AWS credentials & environment

No tool-specific config file is required. Credentials and region resolve through the AWS SDK default chain, including common variables such as:

- `AWS_PROFILE`, `AWS_REGION` / `AWS_DEFAULT_REGION`
- `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`
- Shared config files under `~/.aws/`

IAM permission requirements: [docs/usage/PERMISSIONS.md](docs/usage/PERMISSIONS.md). API cost notes: [docs/usage/COST.md](docs/usage/COST.md).

### Files & paths

| Path | Purpose |
|------|---------|
| `aws-access-data.json` | Default `collect` output in the current working directory |
| `~/.aws-access-map/cache/` | Per-account collection cache (`{accountID}-{timestamp}.json`) |

## Output and exit codes

- **Formats:** `--format text` (default, human-readable) or `--format json` (stdout). With JSON, progress messages go to stderr so pipelines stay clean.
- **Success:** exit code `0`.
- **Errors:** non-zero (typically `1`) when flag validation fails, AWS/collection fails, or the command cannot complete.
- **`simulate validate`:** exits `1` when security issues are detected (intended for CI gates); exits `0` when none are found.

## Key Features

### Complete IAM policy evaluation

Implements AWS-style evaluation in order:

1. **SCPs** — organization-level constraints
2. **Permission boundaries** — principal-level allowlist
3. **Session policies** — temporary session constraints
4. **Explicit denies** — always win
5. **Explicit allows** — grant access
6. **Implicit deny** — default

### Multi-account support

```bash
aws-access-map collect --all-accounts
aws-access-map collect --all-accounts --role-name CustomAuditRole
```

**Requirements:**

- Run from the AWS Organizations management account
- Cross-account role in member accounts (default: `OrganizationAccountAccessRole`)
- See [docs/usage/PERMISSIONS.md](docs/usage/PERMISSIONS.md)

### Condition evaluation

Supports 22 operators: `StringEquals`, `StringNotEquals`, `StringLike`, `Bool`, `IpAddress`, `NotIpAddress`, `NumericEquals` / `NotEquals` / `LessThan` / `LessThanEquals` / `GreaterThan` / `GreaterThanEquals`, `DateEquals` / `NotEquals` / `LessThan` / `LessThanEquals` / `GreaterThan` / `GreaterThanEquals`, `ArnEquals` / `ArnNotEquals` / `ArnLike` / `ArnNotLike`.

```bash
aws-access-map who-can "*" --action "*" --source-ip "203.0.113.50"
aws-access-map who-can "arn:aws:iam::*:*" --action "iam:*" --mfa
```

### Incremental caching

```bash
aws-access-map collect --no-cache      # full collection
aws-access-map collect --incremental   # delta when prior cache exists
```

Tracks resource metadata (policy hashes / LastModified), fetches only changes when possible, and falls back to a full collection when needed.

### IAM groups

Collects groups (inline + managed policies), resolves memberships, and inherits allows/denies onto users (group denies override user allows).

## What It Collects

**IAM entities:**

- IAM users and roles (inline + managed policies)
- IAM groups with membership resolution
- Permission boundaries
- Service Control Policies (with `--include-scps`, or automatically with `--all-accounts`)
- Role trust policies and assumption chains

**Resource policies:**

- S3, KMS, SQS, SNS, Secrets Manager
- Lambda functions
- API Gateway REST APIs
- ECR repositories
- EventBridge event buses

**Multi-account:**

- Organization-wide collection (`--all-accounts`)

See [docs/usage/PERMISSIONS.md](docs/usage/PERMISSIONS.md) for required IAM permissions.

## How It Works

```
┌─────────┐    ┌───────┐    ┌───────┐
│ Collect │ -> │ Graph │ -> │ Query │
└─────────┘    └───────┘    └───────┘
  AWS APIs    In-memory   BFS/Policy
  ~seconds     < 1 sec     typically < 100ms
```

1. **Collect** — fetches policies via the AWS SDK; `collect` writes JSON and optionally caches locally
2. **Graph** — builds an in-memory structure (principals → actions → resources)
3. **Query** — traverses the graph (BFS for paths) and evaluates SCPs, boundaries, sessions, denies/allows, and conditions

## Comparison

| Feature | aws-access-map | AWS IAM Policy Simulator | Commercial Tools |
|---------|----------------|--------------------------|------------------|
| **Speed** | Seconds for typical accounts | Manual, one-at-a-time | Minutes (scanning) |
| **Cost** | Free | Free | Paid |
| **Offline** | ✅ Yes (`simulate` + local files / cache) | ❌ No | ❌ Usually no |
| **Multi-account** | ✅ Yes | ❌ No | ✅ Yes |
| **Role chains** | ✅ Yes (BFS) | ❌ No | Limited |
| **SCPs** | ✅ Yes | ✅ Yes | ✅ Yes |
| **Conditions** | ✅ Yes (22 operators) | ✅ Yes | ✅ Yes |
| **CLI-first** | ✅ Yes | ❌ UI-based | Often UI-based |

## Roadmap

Completed through **v1.0.x**:

- ✅ IAM collection & basic queries; resource policies; role chains; conditions
- ✅ SCPs; permission boundaries; session policies; caching; multi-account
- ✅ IAM groups; Lambda / API Gateway / ECR / EventBridge; policy simulation; incremental caching
- ✅ NotAction/NotResource; 13 security pattern detectors (`report`)

**Next** (see [docs/project/ROADMAP.md](docs/project/ROADMAP.md)):

- ⏳ Web UI for visualization
- ⏳ Export formats (HTML / CSV / PDF)
- ⏳ Resource tagging support
- ⏳ Real-time change detection

## Development

```bash
git clone https://github.com/pfrederiksen/aws-access-map
cd aws-access-map

# Build / install
make build          # → ./build/aws-access-map
make install        # → $(go env GOPATH)/bin/aws-access-map
make test           # go test -v ./...
make clean

# Or invoke Go directly (matches CI)
go test -v -race -coverprofile=coverage.out -covermode=atomic ./...
go build -o build/aws-access-map ./cmd/aws-access-map
```

**CI** (`.github/workflows/test.yml`): tests on Ubuntu/macOS/Windows with Go 1.23, `golangci-lint`, and a build check on pull requests and pushes to `main`.

**Release** (`.github/workflows/release.yml` + GoReleaser): pushing a `v*` tag builds cross-platform binaries, checksums, a GitHub Release, and updates the Homebrew tap. Version bumps can be triggered via [bump-version.yml](https://github.com/pfrederiksen/aws-access-map/actions/workflows/bump-version.yml) or `./scripts/release.sh` — details in [docs/development/RELEASING.md](docs/development/RELEASING.md).

## Contributing

Contributions welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and workflow.

**Useful contribution areas:**

- Additional resource types (ECS, EFS, RDS, DynamoDB, etc.)
- Broader condition-key coverage
- Performance optimizations
- Documentation improvements

## License

MIT License — see [LICENSE](LICENSE) for details.

Copyright (c) 2026 aws-access-map contributors

## Support

- 📖 [Documentation](docs/README.md)
- 🐛 [Issue Tracker](https://github.com/pfrederiksen/aws-access-map/issues)
- 💬 [Discussions](https://github.com/pfrederiksen/aws-access-map/discussions)

---

**Built with ❤️ for DevOps engineers debugging permissions at 3am.**
