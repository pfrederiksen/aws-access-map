# Architecture

`aws-access-map` collects policies, builds an in-memory graph, and answers access questions against that graph. One command path, no server, no database.

Read [SECURITY.md](../SECURITY.md) for what a result is allowed to mean. This page is how the code is put together.

## Layout

```
cmd/aws-access-map/     CLI (cobra). Commands, flags, cache policy, output files.
internal/collector/     AWS SDK calls. One file per resource service, plus IAM and Organizations.
internal/policy/        Parse policy JSON. Wildcard matching for actions and resources.
internal/policy/conditions/   The 22 condition operators the graph actually calls.
internal/graph/         Principals, allows, denies, trust edges. CanAccess evaluation order.
internal/query/         who-can, path (BFS), report pattern detectors, risk score, compliance mapping.
internal/cache/         Private on-disk cache and the post-collection diff used by --incremental.
internal/simulation/    Load local JSON and compare two graphs. No AWS.
pkg/types/              Shared structs. JSON field names are the Go names.
pkg/output/             Text and JSON formatters.
```

`internal/policy.EvaluateCondition` is a leftover that lists condition keys and returns true. The graph does not call it. Condition decisions go through `internal/policy/conditions.Evaluate`.

## Collection

`Collector.Collect` is sequential:

1. `sts:GetCallerIdentity` for the account ID. This works for users and roles. `iam:GetUser` is not used for identity.
2. IAM users, roles, and groups. Inline and attached policy lists are paginated. Trust policies come from `ListRoles`.
3. Resource policies. A list error becomes a warning and an empty set for that service, not a failed command. See [SECURITY.md](../SECURITY.md) for which gaps under-report and which over-report.
4. SCPs and the OU path, only when `includeSCPs` is set. Access denied on `ListPolicies` is a warning, not a hard failure.

`CollectOrganization` lists accounts from the management (or delegated admin) credentials, collects the caller account directly, and assumes `--role-name` in every other active account with session name `aws-access-map`. Suspended accounts are skipped. A member account that fails is counted and the run continues.

Regional collectors use one region. S3 `ListBuckets` is global; `GetBucketPolicy` uses the configured client.

There is no data-plane read. Secrets Manager uses `GetResourcePolicy`, never `GetSecretValue`.

## Graph

Nodes are principals and resources. Edges are allows, denies, and trust (`sts:AssumeRole`).

`CanAccess` order:

1. SCP filter for the principal's account and OU path. No SCPs loaded means this step allows.
2. Permission boundary. A boundary must explicitly allow. A boundary that failed to download is absent, so this step does not restrict that principal.
3. Session policy on the evaluation context, if one was supplied. Collection does not attach the caller's live session policy.
4. Explicit denies on the principal, then denies inherited from groups. Condition evaluation errors count as a match.
5. Explicit allows on the principal. Condition errors skip that allow. Group allows are checked by calling `CanAccess` on the group ARN.
6. Implicit deny.

`NotAction` and `NotResource` are applied on those edges. Wildcard matching is `github.com/gobwas/glob` after a few exact-match fast paths. Action patterns are lowercased; AWS action names are case-insensitive in practice here, resource ARNs are not.

`query.FindPaths` is a BFS over trust edges, then `CanAccess` at the end of each chain. Depth is capped at 5 hops and 10 paths.

`report` runs pattern detectors in `internal/query/patterns.go` (admin, public principal, cross-account, sensitive actions, privilege escalation, missing MFA signals, and the rest). Severities are heuristic. They are not a compliance attestation, even where a finding is tagged with a CIS or PCI control id.

## Cache

Cache files live in `~/.aws-access-map/cache/`, directory mode `0700`, file mode `0600`. Names are `<12-digit-account-id>-<timestamp>.json`. Anything else is rejected so an account id cannot escape the directory.

`collect` reads the cache first unless `--no-cache`, and writes it after a fresh collection unless `--no-cache`. `--cache` fails instead of collecting when the entry is missing or older than `--cache-ttl` (default 24h).

`who-can`, `path`, and `report` use the same read path and do not write. That keeps a cache collected with `--include-scps` from being replaced by a query that did not load SCPs.

`--incremental` calls `IncrementalCollect`, which still runs a full `Collect`, hashes policies, and returns a change set. The speedup described in older docs is not what the code does.

`--all-accounts` does not use the cache.

## CLI output

`collect -o` writes JSON mode `0600`. `--format json` sends the summary to stdout and progress to stderr. `simulate validate` exits 1 when heuristics fire.

Version, commit, and date are link-time variables (`main.version`, `main.commit`, `main.date`). A binary built without ldflags reports `dev`. The Makefile and GoReleaser set them.

## Adding a resource type

Copy the shape of `internal/collector/s3.go` or `lambda.go`:

1. List with a paginator. On failure, `c.addWarning` and return the resources gathered so far. Do not fail the whole collect, and do not return success with no warning.
2. Fetch the resource policy. Count documents you could not read and warn once.
3. Parse with `c.parsePolicy` (URL-decodes, then JSON).
4. Append a `types.Resource` with a stable ARN and a `ResourceType` constant.
5. Call the collector from `Collector.Collect`.
6. Teach `graph.Build` to turn that resource policy into edges if it does not already for a generic resource policy.
7. Add a fixture under `testdata/` and a table test. Do not call AWS from unit tests.

IAM policy documents from `GetPolicyVersion` are URL-encoded. `policy.Parse` handles that. `Statement` may be one object or an array; `PolicyDocument.UnmarshalJSON` accepts both and stores a slice. `Action`, `Resource`, `Principal`, `NotAction`, and `NotResource` are `interface{}` because each one may be a string or an array. If you add a field, check a real document, not only the IAM docs examples.

## Testing

```bash
go test ./...
go test -race -coverprofile=coverage.out ./internal/graph/ ./internal/policy/... ./internal/query/
```

Core packages (`graph`, `policy`, `conditions`, `query`) are where evaluation bugs hide. Collectors are thin SDK wrappers; prefer tests for parsing, matching, and `CanAccess` over mocks of every AWS call.

Coverage numbers in older notes go stale. Trust `go tool cover`, not this file.

## Non-goals

- Editing policies or remediating findings
- Watching CloudTrail and updating the graph live
- A hosted service. Data stays on the machine that ran the command.
- Claiming parity with the IAM policy evaluation engine. Unsupported operators and missing resource types are documented gaps, not implied allows.
