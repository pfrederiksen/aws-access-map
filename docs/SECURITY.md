# Security model

`aws-access-map` is a local, read-only map of IAM and resource policies. It answers "who might be able to do this, given what we collected and the condition context you supplied?"

It is not AWS IAM Access Analyzer, the IAM Policy Simulator service, or a live authorization decision. A result can miss access, or report access that a condition, SCP, or service guardrail would block. Read this page before you act on a finding or on the absence of one.

## What a result means

Evaluation follows this order:

1. Service Control Policies, when they were collected
2. Permission boundaries
3. Session policies, when one is present on the evaluation context
4. Explicit denies (identity, group, and resource)
5. Explicit allows
6. Implicit deny

Deny evaluation fails closed: if a deny's condition cannot be evaluated, the deny is treated as matching. Allow evaluation fails closed the other way: if an allow's condition cannot be evaluated, that allow is skipped.

### Condition context

The default context is not "this request, right now." It is a partial stand-in:

| You pass | Default if omitted | Effect on the answer |
| --- | --- | --- |
| `--source-ip` | `0.0.0.0`, which is treated as matching every `IpAddress` / `NotIpAddress` check | IP-restricted allows are reported as access. Pass a real address to test a specific network. |
| `--mfa` | MFA is absent | Allows that require `aws:MultiFactorAuthPresent` = true do not match. |
| `--org-id` | empty | Allows that require `aws:PrincipalOrgID` do not match. |
| `--principal-arn` | empty | Allows that require `aws:PrincipalArn` do not match. |

Supported operators: `StringEquals`, `StringNotEquals`, `StringLike`, `Bool`, `IpAddress`, `NotIpAddress`, `NumericEquals`, `NumericNotEquals`, `NumericLessThan`, `NumericLessThanEquals`, `NumericGreaterThan`, `NumericGreaterThanEquals`, `DateEquals`, `DateNotEquals`, `DateLessThan`, `DateLessThanEquals`, `DateGreaterThan`, `DateGreaterThanEquals`, `ArnEquals`, `ArnNotEquals`, `ArnLike`, `ArnNotLike`.

Anything else (`ForAllValues`, `ForAnyValue`, `IfExists`, `Null`, `StringEqualsIgnoreCase`, and the rest) is unsupported. On an Allow, that statement does not grant. On a Deny, that statement is treated as a deny.

Tag keys, numeric request keys, and `aws:SourceArn` are not filled in from AWS. They only match if you have some other way to put them in the evaluation context, which the CLI does not currently do. Treat tag-based and request-based policies as unevaluated.

Text and JSON answers include this caveat. Do not strip it out of a report you hand to someone else.

## What collection includes

Identity comes from `sts:GetCallerIdentity`. That call works for IAM users, assumed roles, SSO roles, and instance roles. The tool does not need `iam:GetUser` to discover the account.

Collected, when the caller is allowed to read them:

- IAM users, roles, and groups, including inline and attached managed policies, trust policies, and permission boundaries
- Group membership, and the allows and denies a user inherits from groups
- Resource policies for S3, KMS, SQS, SNS, Secrets Manager, Lambda, API Gateway REST APIs, ECR, and EventBridge
- Service Control Policies and OU paths, only with `collect --include-scps` or `collect --all-accounts`

S3 bucket listing is account-global. Every other resource collector uses the single region in `--region` (or the profile default, otherwise `us-east-1`). A queue, key, or function in another region is invisible until you collect that region too.

`who-can`, `path`, and `report` reuse a fresh cache from `collect` and do not write the cache. A cache built with `--include-scps` keeps those SCPs for later queries. A cache miss collects without SCPs, so a live query can show access an SCP would deny. Run `collect --include-scps` first when organization guardrails matter.

`collect --all-accounts` reads the caller account with the current credentials. It assumes `--role-name` (default `OrganizationAccountAccessRole`) only in other active accounts, one account at a time. The assume-role session name is `aws-access-map`, so you can find it in CloudTrail. The command writes a multi-account JSON file and does not fill the single-account cache. `who-can`, `path`, and `report` do not read that file.

## What collection does not include

These are absent from the graph. Access that depends on them will be wrong:

- Secret values. Secrets Manager collection calls `ListSecrets` and `GetResourcePolicy` only.
- Object bodies, queue messages, parameter values, or any other data-plane read
- S3 Block Public Access, ACLs, and access points
- KMS grants
- Resource Control Policies
- IAM Identity Center permission sets, except where they already appear as `AWSReservedSSO_*` roles in the account
- Session policies attached to a live STS session. The evaluator can apply one if it is present in the data; collection does not fetch the caller's session policy.
- VPC endpoint policies, resource-based policies for services not listed above
- A second region, unless you run collect again with that `--region`

`--incremental` still performs a full collection. It then compares policy hashes with the previous cache and prints what was added, modified, or removed. It does not skip AWS API calls.

## Incomplete collection

A missing permission used to look like an empty account. List failures and unreadable policies are now warnings on the collection result, in the text summary, and in `--format json` (`warnings`).

Read them. Two cases change the direction of the error:

- A service that could not be listed is missing. `who-can` will under-report access to it.
- A permission boundary that could not be read is ignored. `who-can` may over-report what that principal can do.

S3 buckets whose policy could not be read are kept in the graph with no policy. Public or cross-account access on those buckets will be missing.

## Files on disk

Collected policies are a map of the account. Treat the files like secrets.

| Path | Mode | Contents |
| --- | --- | --- |
| `aws-access-data.json` (or `-o`) | `0600` | Full collection for the account or organization |
| `~/.aws-access-map/cache/` | `0700` | Per-account cache |
| `~/.aws-access-map/cache/<account-id>-*.json` | `0600` | Same data as a collection file |

Account IDs used in cache filenames must be 12 digits. Values such as `../` are rejected.

The tool does not upload these files. It also does not stop you from committing them. Keep them out of git, tickets, and chat transcripts. `cache clear` deletes cache files. Deleting the JSON output is your job.

`--debug` prints excerpts of policy documents and API errors to the terminal. Do not record a debug session if the scrollback is shared.

## Credentials and privileges

Credentials come from the AWS SDK default chain: environment variables, `~/.aws/credentials` and `~/.aws/config`, or the instance or task role. The tool does not write credentials and does not accept an access key flag.

Every AWS call is a read, plus `sts:AssumeRole` when `--all-accounts` enters a member account. Required actions are listed in [PERMISSIONS.md](usage/PERMISSIONS.md). Use a dedicated audit role. `SecurityAudit` covers most of the IAM and resource reads; add the Organizations actions only where you collect SCPs.

The cross-account role you name is assumed with the caller's credentials. A typo or an overly broad role trusts more of the organization than this tool needs. Scope that role to the read APIs in PERMISSIONS.md, not `AdministratorAccess`, if you can.

## `simulate` and untrusted JSON

`simulate` does not call AWS. It will parse whatever JSON you pass to `--data`, `--before`, `--after`, and `--add-policy`, and it will build a graph from it. That is safe in the sense that it does not become credentials. It is not safe in the sense that a hostile file can make the tool print a confident answer about a fictional account. Only simulate files you collected or wrote.

`simulate validate` exits 1 when its heuristics find an issue. A zero exit means those heuristics were quiet, not that the policy is safe.

## Reporting a security bug

If evaluation hides real access, or collection writes policies somewhere other than the files above, open a GitHub issue or contact the maintainers privately if the details should not be public. Include the policy shape (redacted), the command, and what AWS would actually allow.
