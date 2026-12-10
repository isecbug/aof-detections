# SUP-001 evidence

Generated from AIR-DS-2026-001 v1.0.0 (raw dataset files, no SIEM). Times are UTC. Credentials in command lines are masked; long values are truncated.

## Data sources

| Dataset file | Table | Fields used |
|---|---|---|
| `Azure Logs/law-mizan-soc/W3CIISLog.jsonl.gz` | Sentinel `W3CIISLog` | TimeGenerated, Computer, cIP, csMethod, csUriStem, csUserAgent, scStatus |

## Where it fires

Output of [`replay.sql`](replay.sql) (6 rows):

| client_ip | via_gateway | downloads | files | user_agents | first_seen | last_seen |
|---|---|---|---|---|---|---|
| 10.10.4.5 | True | 5 | ['/uploads/kyc/CUS-777777/pp.exe', '/uploads/kyc/CUS-777777/Rubeus.exe', '/uploads/kyc/CU… | ['curl/7.88.1'] | 2026-12-06 20:47:38+00:00 | 2026-12-06 20:53:10+00:00 |
| 10.10.1.10 | False | 3 | ['/uploads/kyc/CUS-777777/Certify.exe', '/uploads/kyc/CUS-777777/Rubeus.exe', '/uploads/k… | ['Mozilla/5.0+(Windows+NT;+Windows+NT+10.0;+en-US)+WindowsPowerShell/5.1.26100.33822'] | 2026-12-06 20:53:55+00:00 | 2026-12-06 20:53:57+00:00 |
| 10.10.1.25 | False | 2 | ['/uploads/kyc/CUS-777777/mk.exe', '/uploads/kyc/CUS-777777/Rubeus.exe'] | ['Mozilla/5.0+(Windows+NT;+Windows+NT+10.0;+en-US)+WindowsPowerShell/5.1.26100.33822'] | 2026-12-06 21:09:08+00:00 | 2026-12-06 21:09:08+00:00 |
| 10.10.4.4 | True | 3 | ['/uploads/kyc/CUS-777777/ad/CustomData.bin', '/uploads/kyc/CUS-777777/mk.exe', '/uploads… | ['curl/7.88.1'] | 2026-12-06 21:56:59+00:00 | 2026-12-06 23:55:14+00:00 |
| 10.10.2.11 | False | 1 | ['/uploads/kyc/CUS-777777/mk.exe'] | ['Mozilla/5.0+(Windows+NT;+Windows+NT+10.0;+en-US)+WindowsPowerShell/5.1.26100.9818'] | 2026-12-06 21:58:34+00:00 | 2026-12-06 21:58:34+00:00 |
| 10.10.2.12 | False | 1 | ['/uploads/kyc/CUS-777777/mk.exe'] | ['Mozilla/5.0+(Windows+NT;+Windows+NT+10.0;+en-US)+WindowsPowerShell/5.1.26100.9818'] | 2026-12-06 22:11:32+00:00 | 2026-12-06 22:11:32+00:00 |

## Sample records

**Downloads by internal hosts (gateway addresses excluded)**

| TimeGenerated | cIP | csMethod | csUriStem | csUserAgent | scStatus |
|---|---|---|---|---|---|
| 2026-12-06 20:53:55 | 10.10.1.10 | GET | /uploads/kyc/CUS-777777/Certify.exe | Mozilla/5.0+(Windows+NT;+Windows+NT+10.0;+en-US)+WindowsPowe | 200 |
| 2026-12-06 20:53:55 | 10.10.1.10 | GET | /uploads/kyc/CUS-777777/Rubeus.exe | Mozilla/5.0+(Windows+NT;+Windows+NT+10.0;+en-US)+WindowsPowe | 200 |
| 2026-12-06 20:53:57 | 10.10.1.10 | GET | /uploads/kyc/CUS-777777/mk.exe | Mozilla/5.0+(Windows+NT;+Windows+NT+10.0;+en-US)+WindowsPowe | 200 |
| 2026-12-06 21:09:08 | 10.10.1.25 | GET | /uploads/kyc/CUS-777777/Rubeus.exe | Mozilla/5.0+(Windows+NT;+Windows+NT+10.0;+en-US)+WindowsPowe | 200 |
| 2026-12-06 21:09:08 | 10.10.1.25 | GET | /uploads/kyc/CUS-777777/mk.exe | Mozilla/5.0+(Windows+NT;+Windows+NT+10.0;+en-US)+WindowsPowe | 200 |
| 2026-12-06 21:58:34 | 10.10.2.11 | GET | /uploads/kyc/CUS-777777/mk.exe | Mozilla/5.0+(Windows+NT;+Windows+NT+10.0;+en-US)+WindowsPowe | 200 |
| 2026-12-06 22:11:32 | 10.10.2.12 | GET | /uploads/kyc/CUS-777777/mk.exe | Mozilla/5.0+(Windows+NT;+Windows+NT+10.0;+en-US)+WindowsPowe | 200 |

## Reproduce

1. Download the dataset from Hugging Face (accept the terms on the dataset page).
2. From the dataset root, run the replay with DuckDB, e.g. `duckdb < replay.sql`.
