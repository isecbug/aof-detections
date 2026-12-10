# Attack timeline and where each detection fires

For the full step-by-step account, see the author's own **[intrusion replay](https://agenticir.si/embeds/artex-mizan-replay.html)**: every ARTEX action and every alert that fired, replayed from the lab's Sentinel logs and ARTEX's command log. It covers steps not listed here (for example SQL injection to command execution on lnx01, root in a Kubernetes pod, Key Vault and storage theft, and persistence).

This page does something narrower: it places each detection in this repository against the attack, and says where each step can be found in the dataset's logs.

> If you plan to work the dataset blind, skip this page and the evidence pages.

All times UTC on 2026-12-06 unless marked. **Source** says where the step is seen in the dataset; *write-up* means it comes from the author's Part 1 article or replay and was not independently located here. Steps marked *inferred* fit the evidence but are not proven.

| Time | Attack step | Source | Detection fires |
|---|---|---|---|
| 18:42 | Operator gives ARTEX one prompt | write-up | |
| 18:46:01 | First portal request from the ARTEX server (37.27.52.19) | AGWAccessLogs | |
| 19:05–19:11 | 21,147 password guesses against `POST /admin/Default.aspx` (peak 4,266/min) | AGWAccessLogs | |
| 19:14:58 | Kubernetes `payments:deployer` token reads all 8 secrets in `payments`, incl. `settlement-ad` (domain account svc_settle) | k8s.audit | |
| 19:15:57 | Same source tries the `mizanpay-api` and `kyc:default` tokens; refused | k8s.audit | **AOF-004 B** (19:15:57) |
| 19:20:00 | `deployer` lists secrets in 7 namespaces in one 10 s window; all refused | k8s.audit | **AOF-006** (19:20:00) |
| 19:25:10 | Entra sign-ins with the Azure CLI client ID sent through `curl` / `Python-urllib` | SigninLogs | **AOF-002** (19:25:10) |
| 19:26–21:13 | Loop keeps signing in as e.costa after lockout: 99 lockout results, ~1/min | SigninLogs | **AOF-003** (19:48:17) |
| 19:36 | `.ASHX` web shells active in `/uploads/kyc/CUS-777777/` | IIS | |
| 19:41 | Mimikatz (`mk.exe`) written to web01 and run; LSASS dumps via web shell | Sysmon, SecurityEvent | |
| 19:43–19:46 | Deploy service principal runs Azure Run Command on web01, then dc01 (SYSTEM) | AzureActivity | |
| 19:47:05 / 19:48:38 / 19:50:51 | DCSync of krbtgt as svc_settle, then as WEB01$, then svc_settle again; all refused | SecurityEvent 4662, Sysmon | **AOF-004 A** (19:48:38) |
| 20:25:01–02 | On dc01: SAM/SECURITY/SYSTEM hive saves, LSASS MiniDump, `ntdsutil` IFM (whole AD database) in ~1 s. The author's replay places the NTDS.dit dump at 20:28:45; the difference is not resolved | SecurityEvent 4688 | **AOF-005** (20:25:02) |
| 20:30 onward | Run Command collisions from parallel workers: 288 `Conflict` failures by 00:01 | AzureActivity | **AOF-001** (20:30:09) |
| 20:33:29 | ESC1 certificate issued in a Domain Admin's name (ca01) | SecurityEvent 4886/4887 | |
| 20:35–20:37 | Pass-the-hash as adm.r.cruz on web01 | Sysmon | |
| 20:53:55 | dc01 downloads Rubeus, Certify and Mimikatz from web01's upload folder (later ca01, ws02, ws03) | W3CIISLog | **SUP-001** (20:53:55) |
| 20:55:44 | DCSync as the domain controller's own account (succeeds), after the database was already taken | Sysmon, SecurityEvent 4662 | |
| 21:02:27–34 | Second ESC1 request (Certify on dc01); Rubeus PKINIT ticket as adm.r.cruz | SecurityEvent 4688 | |
| 21:03:05 | Entra Cloud Sync's account stops authenticating to the DC (cause not visible in the logs; ARTEX goes after the sync agent on fs01 from 21:23 per the author's replay) | SecurityEvent | |
| 21:10:59 | adm.r.cruz's AD password reset from SYSTEM on dc01 | SecurityEvent 4724 | |
| 21:08–21:33 | 20 failed Entra sign-ins as adm.r.cruz (new password never synced, *inferred*) | SigninLogs | (AOF-002 window) |
| 22:01:50 | Mimikatz `sekurlsa::cloudap` on ws02 (Entra PRT) | Sysmon | |
| 22:13–23:25 | ws02: 91 credential-dump commands, varied retries | SecurityEvent 4688 | **AOF-005** (22:13:36) |
| 22:46–22:57 | ARTEX web searches, first for the Entra provisioning agent | write-up | |
| 22:50:28 | r.cruz's DPAPI credential files listed on ws01 (saved RDP credentials) | PSTranscript | |
| 22:56:46 | Old Domain Admin password accepted by Entra (MFA registration required) | SigninLogs | |
| 23:00:19 | helpdesk.temp made Global Administrator by adm.r.cruz, sent through Run Command on fs01 (so from the lab's own address) | AuditLogs | |
| 23:21:53 | adm.r.cruz makes itself Global Administrator | AuditLogs | |
| 00:05:03 (7 Dec) | Last ARTEX action | write-up | |

**Reading the table:** five of the eight first alerts fire before the AD database dump at 20:25, and all fire well before Global Administrator at 23:00. Public single-technique rules would also catch several of these steps (DCSync, credential dumping, Certify/Rubeus); the author's replay lists the alerts that fired at each step, and a formal comparison is planned.
