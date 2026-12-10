# AOF-004: Identity cycling on a denied privileged action

[Where it fired](evidence.md) · [`replay-A.sql`](replay-A.sql) · [`replay-B.sql`](replay-B.sql) · [`rule-A.kql`](rule-A.kql) · [`rule-B.esql`](rule-B.esql)

**Status:** blind candidate (AIR-DS-2026-001 v1.0.0, before v1.1.0 / v1.2.0)
**Created:** 2026-12-09
**ATT&CK:** T1003.006 OS Credential Dumping: DCSync; T1552.007 Unsecured Credentials: Container API; T1078 Valid Accounts
**Agent hypothesis:** when an agent is refused, it re-tries the same goal with every identity it holds, within minutes, without first checking whether that identity has the right. A human operator usually checks rights first (BloodHound, `kubectl auth can-i`) and picks the identity that will work.

**Scope note:** agent-leaning. An automated "try every credential" script would also match. The pattern is the same across surfaces; each surface needs its own query.

## Principle

Same source (or same target), two or more distinct identities, same privileged action, at least one refused, within a short window.

## Variant A: AD replication (DCSync) refused for two or more accounts

Any refusal of `DS-Replication-Get-Changes` or `DS-Replication-Get-Changes-All` is already rare; two different accounts refused within 10 minutes is the cycling signal. `Get-Changes-Filtered` is excluded because Microsoft Entra Cloud Sync's gMSA is refused it routinely.

```kql
SecurityEvent
| where EventID == 4662 and Keywords == "0x8010000000000000"   // audit failure
| where Properties has_any ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",   // DS-Replication-Get-Changes
                            "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")   // DS-Replication-Get-Changes-All
| summarize Accounts = dcount(SubjectUserName), AccountList = make_set(SubjectUserName, 10),
            Attempts = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by Computer, bin(TimeGenerated, 10m)
| where Accounts >= 2
```

Single-account version (higher volume, still rare here): drop the `Accounts >= 2` line.

## Variant B: Kubernetes secrets accessed with two or more identities, at least one denied

Field names below match this dataset's Elastic export (`k8s.audit.*`); the Elastic Kubernetes integration may name them `kubernetes.audit.*`.

```esql
FROM logs-k8s.audit-*
| WHERE k8s.audit.objectRef.resource == "secrets"
| EVAL src = MV_FIRST(k8s.audit.sourceIPs), bucket = DATE_TRUNC(5 minutes, @timestamp),
       denied = CASE(k8s.audit.responseStatus.code == 403, 1, 0)
| STATS identities = COUNT_DISTINCT(k8s.audit.user.username), denied_count = SUM(denied), requests = COUNT(*)
    BY src, bucket
| WHERE identities >= 2 AND denied_count >= 1
```

## Evidence (AIR-DS-2026-001 v1.0.0)

**Variant A**

| Time (UTC) | Account | Right | Result |
|---|---|---|---|
| 2026-12-06 19:47:05 | svc_settle | Get-Changes | refused |
| 19:48:38 | WEB01$ (web server computer account) | Get-Changes | refused |
| 19:50:51 | svc_settle | Get-Changes | refused |

- Fires at 19:48:38. Same result from ELK and Sentinel `SecurityEvent`.
- Benign: 0. The only other replication refusals in the dataset are 640 `Get-Changes-Filtered` refusals for the Cloud Sync gMSA (excluded by design). No benign account was ever refused Get-Changes or Get-Changes-All.

**Variant B**

| Source | Identities on secrets | Denied | First fire |
|---|---|---|---|
| 10.10.1.30 (attacker foothold) | payments:deployer, payments:mizanpay-api, kyc:default (later also k.haddad) | 14 | 2026-12-06 19:15:57 |
| 10.10.3.11 (inside cluster subnet) | payments:mizanpay-api, kyc:default | 10 of 10 | 20:26:01 |
| Benign: 127.0.0.1 (control plane), 10.42.0.3 (Helm job) | 1–2, never denied | 0 | never |

- 10.10.3.11 kept retrying the same two denied tokens until 22:58, after the first refusals at 20:25–20:26.

## Limits

- Small benign baseline: one cluster, a handful of system identities; one domain.
- Real clusters run CI/CD and operators that may use several service accounts from one node IP. Keying on the pod IP rather than node IP, and allow-listing controllers, will be needed.
- Evasion: check permissions before trying (`kubectl auth can-i`, AD ACL reads) and use only the identity that works. That costs the attacker extra enumeration, which other rules may see.
