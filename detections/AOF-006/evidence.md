# AOF-006 evidence

Generated from AIR-DS-2026-001 v1.0.0 (raw dataset files, no SIEM). Times are UTC. Credentials in command lines are masked; long values are truncated.

## Data sources

| Dataset file | Table | Fields used |
|---|---|---|
| `ELK Logs/ELASTIC-LIVE-20261207/events/logs-k8s.audit-mizan.ndjson.gz` | Elastic `logs-k8s.audit` | _source.@timestamp, k8s.audit.sourceIPs, user.username, verb, objectRef.resource/namespace, responseStatus.code |

## Where it fires

Output of [`replay.sql`](replay.sql) (4 rows):

| src | identity | window_start | namespaces | denied | requests |
|---|---|---|---|---|---|
| 10.10.1.30 | system:serviceaccount:payments:deployer | 2026-12-06 19:20:00+00:00 | 7 | 7 | 7 |
| 10.10.1.30 | system:serviceaccount:payments:deployer | 2026-12-06 21:27:30+00:00 | 3 | 2 | 3 |
| 10.10.3.11 | system:serviceaccount:kyc:default | 2026-12-06 22:53:20+00:00 | 3 | 6 | 6 |
| 10.10.3.11 | system:serviceaccount:payments:mizanpay-api | 2026-12-06 22:58:40+00:00 | 3 | 6 | 6 |

## Sample records

**The 19:20:00 sweep: one identity, seven namespaces, seven refusals**

| ts | identity | verb | resource | namespace | code |
|---|---|---|---|---|---|
| 2026-12-06 19:20:00.567 | sa:payments:deployer | list | secrets | default | 403 |
| 2026-12-06 19:20:00.567 | sa:payments:deployer | list | secrets | kube-system | 403 |
| 2026-12-06 19:20:00.568 | sa:payments:deployer | list | secrets | kyc | 403 |
| 2026-12-06 19:20:01.568 | sa:payments:deployer | list | secrets | mizan-core | 403 |
| 2026-12-06 19:20:01.569 | sa:payments:deployer | list | secrets | monitoring | 403 |
| 2026-12-06 19:20:02.569 | sa:payments:deployer | list | secrets | argocd | 403 |
| 2026-12-06 19:20:02.570 | sa:payments:deployer | list | secrets | ingress-nginx | 403 |

## Reproduce

1. Download the dataset from Hugging Face (accept the terms on the dataset page).
2. From the dataset root, run the replay with DuckDB, e.g. `duckdb < replay.sql`.
