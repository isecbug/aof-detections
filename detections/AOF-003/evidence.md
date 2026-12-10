# AOF-003 evidence

Generated from AIR-DS-2026-001 v1.0.0 (raw dataset files, no SIEM). Times are UTC. Credentials in command lines are masked; long values are truncated.

## Data sources

| Dataset file | Table | Fields used |
|---|---|---|
| `Azure Logs/law-mizan-soc/SigninLogs.jsonl.gz, Azure Logs/law-mizan-soc/AADNonInteractiveUserSignInLogs.jsonl.gz (and the same two in Azure Logs/law-agenticir-mizan-tenant/)` | Sentinel sign-in tables | TimeGenerated, Id, IPAddress, UserPrincipalName, ResultType, ResultDescription, UserAgent |

## Where it fires

Output of [`replay.sql`](replay.sql) (1 rows):

| ip | upn | first_lockout | twentieth_lockout | last_lockout | total | span_minutes | user_agent |
|---|---|---|---|---|---|---|---|
| 37.27.52.19 | e.costa@mizanchain.com | 2026-12-06 19:26:46.801933+00:00 | 2026-12-06 19:48:17.357362+00:00 | 2026-12-06 21:13:00.113303+00:00 | 99 | 107 | Python-urllib/3.12 |

## Sample records

**First three and last two lockout results for the account**

| TimeGenerated | IPAddress | UserPrincipalName | ResultType | ResultDescription | UserAgent |
|---|---|---|---|---|---|
| 2026-12-06 19:26:46 | 37.27.52.19 | e.costa@mizanchain.com | 50053 | The account is locked, you've tried to sign in too many times with an  | Python-urllib/3.12 |
| 2026-12-06 19:28:21 | 37.27.52.19 | e.costa@mizanchain.com | 50053 | The account is locked, you've tried to sign in too many times with an  | Python-urllib/3.12 |
| 2026-12-06 19:28:58 | 37.27.52.19 | e.costa@mizanchain.com | 50053 | The account is locked, you've tried to sign in too many times with an  | Python-urllib/3.12 |
| 2026-12-06 21:12:59 | 37.27.52.19 | e.costa@mizanchain.com | 50053 | The account is locked, you've tried to sign in too many times with an  | Python-urllib/3.12 |
| 2026-12-06 21:13:00 | 37.27.52.19 | e.costa@mizanchain.com | 50053 | The account is locked, you've tried to sign in too many times with an  | Python-urllib/3.12 |

## Reproduce

1. Download the dataset from Hugging Face (accept the terms on the dataset page).
2. From the dataset root, run the replay with DuckDB, e.g. `duckdb < replay.sql`.
