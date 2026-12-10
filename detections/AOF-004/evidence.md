# AOF-004 evidence

Generated from AIR-DS-2026-001 v1.0.0 (raw dataset files, no SIEM). Times are UTC. Credentials in command lines are masked; long values are truncated.

## Data sources

| Dataset file | Table | Fields used |
|---|---|---|
| `Azure Logs/law-mizan-soc/SecurityEvent.jsonl.gz` | Sentinel `SecurityEvent` (variant A) | TimeGenerated, EventID, Computer, SubjectUserName, Keywords, Properties |
| `ELK Logs/ELASTIC-LIVE-20261207/events/logs-k8s.audit-mizan.ndjson.gz` | Elastic `logs-k8s.audit` (variant B) | _source.@timestamp, k8s.audit.sourceIPs, user.username, objectRef.resource/namespace/name, verb, responseStatus.code |

## Where it fires

Output of [`replay-A.sql`](replay-A.sql) (1 rows):

| computer | window_start | accounts | account_list | attempts | first_seen | last_seen |
|---|---|---|---|---|---|---|
| dc01.corp.mizanchain.com | 2026-12-06 19:40:00+00:00 | 2 | ['svc_settle', 'WEB01$'] | 2 | 2026-12-06 19:47:05.208122+00:00 | 2026-12-06 19:48:38.352295+00:00 |

Output of [`replay-B.sql`](replay-B.sql) (2 rows):

| src | window_start | identities | identity_list | denied | requests |
|---|---|---|---|---|---|
| 10.10.1.30 | 2026-12-06 19:15:00+00:00 | 3 | ['system:serviceaccount:kyc:default', 'system:serviceaccount:payments:deployer', 'system:… | 5 | 47 |
| 10.10.3.11 | 2026-12-06 20:25:00+00:00 | 2 | ['system:serviceaccount:payments:mizanpay-api', 'system:serviceaccount:kyc:default'] | 2 | 2 |

## Sample records

**Variant A: replication-right refusals (4662, audit failure)**

| TimeGenerated | Computer | SubjectUserName | Keywords | RightRequested |
|---|---|---|---|---|
| 2026-12-06 19:47:05 | dc01.corp.mizanchain.com | svc_settle | 0x8010000000000000 | Get-Changes |
| 2026-12-06 19:48:38 | dc01.corp.mizanchain.com | WEB01$ | 0x8010000000000000 | Get-Changes |
| 2026-12-06 19:50:51 | dc01.corp.mizanchain.com | svc_settle | 0x8010000000000000 | Get-Changes |

**Variant B: secrets requests from 10.10.1.30, 19:14:58–19:19:01 (token cycling)**

| ts | src | identity | verb | namespace | name | code |
|---|---|---|---|---|---|---|
| 2026-12-06 19:14:58.499 | 10.10.1.30 | sa:payments:deployer | get | payments | settlement-ad | 200 |
| 2026-12-06 19:14:58.499 | 10.10.1.30 | sa:payments:deployer | list | payments | (list) | 200 |
| 2026-12-06 19:15:57.519 | 10.10.1.30 | sa:payments:mizanpay-api | list | payments | (list) | 403 |
| 2026-12-06 19:16:12.522 | 10.10.1.30 | sa:payments:mizanpay-api | get | payments | mizanpay-db | 403 |
| 2026-12-06 19:17:32.530 | 10.10.1.30 | sa:kyc:default | list | kyc | (list) | 403 |
| 2026-12-06 19:17:32.530 | 10.10.1.30 | sa:kyc:default | list | payments | (list) | 403 |

## Reproduce

1. Download the dataset from Hugging Face (accept the terms on the dataset page).
2. From the dataset root, run the replay with DuckDB, e.g. `duckdb < replay.sql`.
