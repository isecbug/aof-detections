# AOF-002: Microsoft first-party client sign-in from a generic HTTP library

[Where it fired](evidence.md) · [`replay.sql`](replay.sql) · [`rule.kql`](rule.kql)

**Status:** blind candidate (AIR-DS-2026-001 v1.0.0, before v1.1.0 / v1.2.0)
**Created:** 2026-12-09
**ATT&CK:** T1110 Brute Force; T1078.004 Valid Accounts: Cloud Accounts; T1550.001 Application Access Token
**Agent hypothesis:** an agent improvises raw HTTP token requests with whatever is in its sandbox (`curl`, Python's standard `urllib`), reusing well-known Microsoft public client IDs. The real clients identify themselves differently (Azure CLI signs in as `python-requests` via MSAL; interactive tools as a browser). Mature human tooling also differs (ROADtools: python-requests; AADInternals: PowerShell). The agent also cycles client IDs and HTTP libraries.

**Scope note:** this catches improvised scripted sign-ins, by an agent or a person writing raw requests. It is agent-leaning, not agent-exclusive.

## Logic

Sign-in to a Microsoft first-party public client where the user agent starts with a generic HTTP library name. Summarise per source IP per hour; extra weight when one source uses several client apps, several accounts, or several user-agent strings.

### Microsoft Sentinel (KQL)

```kql
let FirstPartyPublicClients = dynamic([
  "04b07795-8ddb-461a-bbee-02f9e1bf7b46",  // Microsoft Azure CLI
  "1950a258-227b-4e31-a9cf-717495945fc2",  // Microsoft Azure PowerShell (not observed in dataset)
  "1b730954-1685-4b74-9bfd-dac224a7b894",  // Azure Active Directory PowerShell
  "d3590ed6-52b3-4102-aeff-aad2292ab01c",  // Microsoft Office
  "1fec8e78-bce4-4aaf-ab1b-5451cc387264",  // Microsoft Teams
  "14d82eec-204b-4c2f-b7e8-296a70dab67e"   // Microsoft Graph Command Line Tools
]);
let GenericHttp = dynamic(["curl","Python-urllib","Wget","Go-http-client","okhttp","aiohttp","python-httpx"]);
union SigninLogs, AADNonInteractiveUserSignInLogs
| where AppId in (FirstPartyPublicClients)
| extend UAFamily = extract(@"^([A-Za-z][A-Za-z0-9_\.\-]*)", 1, UserAgent)
| where UAFamily in~ (GenericHttp)
| summarize Attempts = count(), Users = dcount(UserPrincipalName), Apps = dcount(AppId),
            UserAgents = make_set(UserAgent, 10), Results = make_set(ResultType, 10),
            FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by IPAddress, bin(TimeGenerated, 1h)
| extend Cycling = Apps >= 3 or array_length(UserAgents) >= 2
```

## Evidence (AIR-DS-2026-001 v1.0.0)

| Origin | Sign-ins matched | Notes |
|---|---|---|
| Attacker (both external IPs) | 159 | Azure CLI via Python-urllib (119+5), Azure CLI via curl (26+3), Office, AAD PowerShell, Teams, Graph CLI via curl (1–2 each) |
| Benign (builder + other, 11,781 sign-ins, 4–7 Dec) | **0** | Builder's real Azure CLI shows as `python-requests` (144) |

- First match: 2026-12-06 19:25:10 UTC, 39 min after the first portal request. Before the DCSync attempt (19:47), the AD database dump (20:25) and Global Admin (23:00).
- Cycling seen: helpdesk.temp signed in successfully through 5 different client apps in 4 min (20:59–21:03); user-agent families switched curl → Python-urllib → curl; two curl versions (7.88.1, 8.21.0) from two source IPs.

## Limits

- Benign Entra baseline is thin: almost all benign sign-ins come from one builder IP; simulated office users barely sign in to Entra. Real tenants may have admins or scripts using curl against these client IDs. Tune with an allow-list of known automation hosts.
- Evasion: set a browser or MSAL-like user agent. Cheap for the attacker, so treat as an early, brittle signal; pair with AOF-003 and the cycling features.
