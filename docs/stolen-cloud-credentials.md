# Web shell → stolen cloud keys (the AntiFox chain)

Automated intrusion platforms (AntiFox, reported by Arctic Wolf Labs in November 2026, and tools like it) run one
chain with little human input: exploit an internet-facing web application, drop a web shell, read `web.config`
and backups for connection strings and cloud keys, then use those keys for hundreds of read-only AWS calls,
`GetSecretValue`, and S3 reads / copies / deletes.

| Phase | Telemetry needed | Signal (tool → weight) |
|---|---|---|
| 1. Web shell | EDR / Sysmon process + file events from the web servers | `parent_process_tree` high (`w3wp → cmd / powershell`), `webshell_drop` |
| 2. Credential harvesting | same | `parent_process_tree` high for discovery children of a server process (`icacls`, `findstr`, `tasklist`, …); `secret_file_access` high (reads of `web.config`, `*.config.bak`, `.aws/credentials`, a content hunt for passwords, `aspnet_regiis -pd`) |
| 3. AWS enumeration | CloudTrail management events | `enumeration_burst` (many read-only calls across services inside 30 min, with refusals or privilege services); `credential_source` (an instance role used from outside the bank's egress, or from several public addresses) |
| 4. Secrets and S3 | CloudTrail management events + **S3 data events** | `secrets_access` (many distinct secrets, or a read straight after a burst); `s3_data_access` (object access by a flagged identity, copies to another account, wholesale deletes) |
| any | a decoy key planted in `web.config` | `canary_credential` high, and the deception fast path |

S3 object-level calls (`GetObject`, `CopyObject`, `DeleteObject`) only exist in CloudTrail when data events are
enabled for the bucket. They are off by default in AWS.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `AEGIS_CLOUD_EGRESS_CIDRS` | unset | The bank's NAT / egress addresses. With it set, an instance-role session from any other public address is high; without it, medium until a second address appears. |
| `AEGIS_CLOUD_ENUM_ALLOW` | unset | Comma-separated substrings of identities that enumerate by design (`role/terraform-plan`, `aws-config`, the CSPM scanner). |
| `AEGIS_CANARY_AWS_KEYS` | unset | Comma-separated decoy access-key ids / user names. Any event presenting one is a confirmed intrusion. |
| `AEGIS_CLOUD_ACTIVITY_WINDOW_S` | 1800 | Sliding window per identity (event time). |
| `AEGIS_CLOUD_ENUM_SERVICES` / `_ACTIONS` | 6 / 25 | Breadth that counts as a burst. |
| `AEGIS_CLOUD_ENUM_DENIED` / `_DENIED_HIGH` | 5 / 15 | Refusals for medium / high on their own. |
| `AEGIS_CLOUD_SECRETS_MEDIUM` / `_HIGH` | 3 / 5 | Distinct secrets read by one identity in the window. |
| `AEGIS_CLOUD_S3_READS` / `_DELETES` / `_DELETES_HIGH` | 200 / 20 / 100 | Object counts for bulk access. |

## Limits

- The window lives in the AEGIS process: a restart forgets up to one window of history.
- Volume alone is never more than medium for S3 reads — batch jobs read many objects. It is high when the same
  identity was already flagged (burst, stolen role), when objects go to another account, or on wholesale deletes.
- A patient attacker who spreads the same calls over many hours stays under the burst threshold; the canary key
  and `credential_source` do not depend on speed.
