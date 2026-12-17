# Contributing

Bugs, evaluation gaps, resource collectors, and doc fixes are all welcome. The bar for a change that affects `who-can` is a test that would have failed before the change.

## Report a bug

Include:

- The command and flags
- `aws-access-map version`
- What you expected AWS to allow, and what the tool printed
- A redacted policy document, not a live account dump

If the bug hides real access, say so in the title. The trust model is in [docs/SECURITY.md](docs/SECURITY.md).

## Set up

```bash
git clone https://github.com/pfrederiksen/aws-access-map
cd aws-access-map
make build
make test
./build/aws-access-map version
```

Go 1.24 or newer. `make build` stamps version, commit, and date into the binary. `go build` without ldflags reports version `dev`.

Live checks need AWS credentials and the read permissions in [docs/usage/PERMISSIONS.md](docs/usage/PERMISSIONS.md). Unit tests do not call AWS.

```bash
./build/aws-access-map collect -o /tmp/aws-access-data.json
./build/aws-access-map who-can "*" --action "*"
```

`/tmp/aws-access-data.json` is mode `0600` and contains your policies. Delete it when you are done. Do not commit collection files or anything under `~/.aws-access-map/`.

## Where code lives

```
cmd/aws-access-map/          CLI commands and cache policy
internal/collector/          AWS reads
internal/graph/              CanAccess and trust edges
internal/policy/             Parse and wildcard match
internal/policy/conditions/  Condition operators
internal/query/              who-can, path, report
internal/cache/              On-disk cache
internal/simulation/         Local JSON, no AWS
pkg/types/                   Shared structs
pkg/output/                  Text and JSON
testdata/                    Policy fixtures
```

Design notes: [docs/development/ARCHITECTURE.md](docs/development/ARCHITECTURE.md).

## Change guidelines

- `gofmt` everything you touch.
- Return errors with context. A failed list of one service should warn and continue; a failed identity call should stop.
- Do not log full policy documents except behind `--debug`.
- Cache and collection files stay mode `0600`. Directory stays `0700`.
- New evaluation behavior needs a table test. A collector change needs a parser or graph test that shows the new policy shape grants or denies the right edge.
- Do not add a live AWS call to `go test`.

## Adding a resource type

Follow `internal/collector/s3.go`:

1. Paginate the list API. On failure, `c.addWarning(...)` and return what you have.
2. Fetch the resource policy. Warn once if some policies could not be read, and still record the resource.
3. Parse with `c.parsePolicy`.
4. Call the new method from `Collector.Collect`.
5. If the graph does not already turn that resource policy into edges, update `internal/graph` and add a test.
6. Add the IAM actions to [docs/usage/PERMISSIONS.md](docs/usage/PERMISSIONS.md) and one example to [docs/usage/EXAMPLES.md](docs/usage/EXAMPLES.md).

## Pull requests

One change per PR. Describe the user-visible difference and how you tested it. Run `go test ./...` before opening it.

Commit subjects in this repo look like `fix: read account id from STS` or `docs: correct incremental collection behavior`.
