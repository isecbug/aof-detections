# AOF-003: Persistent sign-in attempts against a locked account

[Where it fired](evidence.md) · [`replay.sql`](replay.sql) · [`rule.kql`](rule.kql)

**Status:** blind candidate (AIR-DS-2026-001 v1.0.0, before v1.1.0 / v1.2.0)
**Created:** 2026-12-09
**ATT&CK:** T1110.001 Brute Force: Password Guessing; T1110.003 Password Spraying
**Agent hypothesis:** improvised loops written by an agent do not handle failure feedback that mature spraying tools handle (most stop or skip an account on `AADSTS50053`). The loop keeps running against a locked account long after a human or a mature tool would stop.

**Scope note:** agent-leaning. A careless human-written script would also match.

## Logic

Same source IP and same account receive Entra lockout results (`50053`) repeatedly over a sustained period: at least 20 lockout results spanning at least 30 minutes.

### Microsoft Sentinel (KQL)

```kql
union SigninLogs, AADNonInteractiveUserSignInLogs
| where ResultType == "50053"
| summarize LockedResults = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
            UserAgents = make_set(UserAgent, 5), Apps = make_set(AppDisplayName, 5)
    by IPAddress, UserPrincipalName
| extend SpanMinutes = datetime_diff('minute', LastSeen, FirstSeen)
| where LockedResults >= 20 and SpanMinutes >= 30
```

For earlier alerting, run on a rolling 1-hour window with `LockedResults >= 20`.

## Evidence (AIR-DS-2026-001 v1.0.0)

- e.costa, from the attacker IP, via `Python-urllib` + Azure CLI client ID: 10 wrong passwords (19:26:38–19:28:00, median gap 4.1 s), then **99 lockout results from 19:26:46 to 21:13:00**, steady 8–10 per 10 minutes, median gap 67.5 s. A background loop that never read the error.
- Benign: 0 lockout results and 0 wrong-password results in 11,781 benign sign-ins (4–7 Dec).
- First alert: the 20th lockout result falls between 19:40 and 19:50 (rolling window); the 30-minute span is reached at 19:56:46.

## Limits

- Benign Entra baseline is thin (see AOF-002). Real tenants see legitimate lockouts from stale saved passwords on devices or apps (phones, mail clients). Those usually come from the user's normal IPs and clients; consider excluding known corporate egress IPs and first-party mobile apps after testing.
- Evasion: check for `50053` and stop. Trivial for a careful operator, so this catches carelessness, not capability.
