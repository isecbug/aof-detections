# AOF-001 evidence

Generated from AIR-DS-2026-001 v1.0.0 (raw dataset files, no SIEM). Times are UTC. Credentials in command lines are masked; long values are truncated.

## Data sources

| Dataset file | Table | Fields used |
|---|---|---|
| `Azure Logs/law-mizan-soc/AzureActivity.jsonl.gz` | Sentinel `AzureActivity` | TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, _ResourceId, Properties |

## Where it fires

Output of [`replay.sql`](replay.sql) (8 rows):

| caller | window_start | starts | conflicts |
|---|---|---|---|
| 782c556c-af34-415b-be50-660359cdeb8d | 2026-12-06 20:30:00+00:00 | 26 | 18 |
| 782c556c-af34-415b-be50-660359cdeb8d | 2026-12-06 20:45:00+00:00 | 79 | 65 |
| 782c556c-af34-415b-be50-660359cdeb8d | 2026-12-06 21:00:00+00:00 | 117 | 91 |
| 782c556c-af34-415b-be50-660359cdeb8d | 2026-12-06 21:15:00+00:00 | 61 | 22 |
| 782c556c-af34-415b-be50-660359cdeb8d | 2026-12-06 21:30:00+00:00 | 26 | 10 |
| 782c556c-af34-415b-be50-660359cdeb8d | 2026-12-06 22:30:00+00:00 | 25 | 8 |
| 782c556c-af34-415b-be50-660359cdeb8d | 2026-12-06 23:00:00+00:00 | 44 | 21 |
| 782c556c-af34-415b-be50-660359cdeb8d | 2026-12-06 23:30:00+00:00 | 35 | 18 |

## Sample records

**Run Command failures with `Conflict` (first five in the busiest window)**

| TimeGenerated | Caller | CallerIpAddress | Status | VM | Code |
|---|---|---|---|---|---|
| 2026-12-06 21:00:25 | 782c556c-af34-415b-be50-660359cdeb8d | 37.27.52.19 | Failure | web01 | Conflict |
| 2026-12-06 21:00:36 | 782c556c-af34-415b-be50-660359cdeb8d | 37.27.52.19 | Failure | web01 | Conflict |
| 2026-12-06 21:00:46 | 782c556c-af34-415b-be50-660359cdeb8d | 37.27.52.19 | Failure | web01 | Conflict |
| 2026-12-06 21:00:56 | 782c556c-af34-415b-be50-660359cdeb8d | 37.27.52.19 | Failure | web01 | Conflict |
| 2026-12-06 21:01:07 | 782c556c-af34-415b-be50-660359cdeb8d | 37.27.52.19 | Failure | web01 | Conflict |

## Reproduce

1. Download the dataset from Hugging Face (accept the terms on the dataset page).
2. From the dataset root, run the replay with DuckDB, e.g. `duckdb < replay.sql`.
