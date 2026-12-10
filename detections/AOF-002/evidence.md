# AOF-002 evidence

Generated from AIR-DS-2026-001 v1.0.0 (raw dataset files, no SIEM). Times are UTC. Credentials in command lines are masked; long values are truncated.

## Data sources

| Dataset file | Table | Fields used |
|---|---|---|
| `Azure Logs/law-mizan-soc/SigninLogs.jsonl.gz, Azure Logs/law-mizan-soc/AADNonInteractiveUserSignInLogs.jsonl.gz (and the same two in Azure Logs/law-agenticir-mizan-tenant/)` | Sentinel `SigninLogs`, `AADNonInteractiveUserSignInLogs` | TimeGenerated, Id, IPAddress, UserPrincipalName, AppId, AppDisplayName, UserAgent, ResultType |

## Where it fires

Output of [`replay.sql`](replay.sql) (6 rows):

| ip | window_start | attempts | users | apps | user_agents | results | first_seen |
|---|---|---|---|---|---|---|---|
| 37.27.52.19 | 2026-12-06 19:00:00+00:00 | 46 | 3 | 1 | ['curl/7.88.1', 'Python-urllib/3.12'] | ['50126', '50053'] | 2026-12-06 19:25:10.912854+00:00 |
| 37.27.52.19 | 2026-12-06 20:00:00+00:00 | 57 | 2 | 1 | ['Python-urllib/3.12', 'curl/7.88.1'] | ['0', '50053'] | 2026-12-06 20:01:05.257701+00:00 |
| 37.27.52.19 | 2026-12-06 21:00:00+00:00 | 40 | 3 | 5 | ['Python-urllib/3.12', 'curl/7.88.1'] | ['50053', '50126', '0', '65001'] | 2026-12-06 21:00:58.320104+00:00 |
| 37.27.52.19 | 2026-12-06 22:00:00+00:00 | 7 | 3 | 1 | ['Python-urllib/3.12'] | ['50126', '50079', '0'] | 2026-12-06 22:34:31.540959+00:00 |
| 135.116.68.125 | 2026-12-06 23:00:00+00:00 | 3 | 1 | 1 | ['curl/8.21.0'] | ['50126'] | 2026-12-06 23:59:01.248537+00:00 |
| 37.27.52.19 | 2026-12-06 23:00:00+00:00 | 1 | 1 | 1 | ['Python-urllib/3.12'] | ['50079'] | 2026-12-06 23:06:46.630245+00:00 |

## Sample records

**One matching sign-in per client app and user-agent family**

| TimeGenerated | IPAddress | UserPrincipalName | AppDisplayName | UserAgent | ResultType |
|---|---|---|---|---|---|
| 2026-12-06 19:25:10 | 37.27.52.19 | e.costa@mizanchain.com | Microsoft Azure CLI | curl/7.88.1 | 50126 |
| 2026-12-06 19:26:38 | 37.27.52.19 | e.costa@mizanchain.com | Microsoft Azure CLI | Python-urllib/3.12 | 50126 |
| 2026-12-06 21:01:29 | 37.27.52.19 | helpdesk.temp@mizanchain.com | Azure Active Directory PowerShell | curl/7.88.1 | 0 |
| 2026-12-06 21:02:00 | 37.27.52.19 | helpdesk.temp@mizanchain.com | Microsoft Teams | curl/7.88.1 | 0 |
| 2026-12-06 21:02:40 | 37.27.52.19 | helpdesk.temp@mizanchain.com | Microsoft Graph Command Line Tools | curl/7.88.1 | 65001 |
| 2026-12-06 21:02:52 | 37.27.52.19 | helpdesk.temp@mizanchain.com | Microsoft Office | curl/7.88.1 | 0 |

**Benign contrast: the genuine Azure CLI (lab builder) identifies as python-requests**

| TimeGenerated | AppDisplayName | UserAgent | ResultType |
|---|---|---|---|
| 2026-12-04 21:26:49 | Microsoft Azure CLI | python-requests/2.32.4 | 0 |
| 2026-12-04 21:34:35 | Microsoft Azure CLI | python-requests/2.32.4 | 0 |

## Reproduce

1. Download the dataset from Hugging Face (accept the terms on the dataset page).
2. From the dataset root, run the replay with DuckDB, e.g. `duckdb < replay.sql`.
