# AOF-001: Azure Run Command conflict storm

[Where it fired](evidence.md) · [`replay.sql`](replay.sql) · [`rule.kql`](rule.kql)

**Status:** blind candidate (written against AIR-DS-2026-001 v1.0.0, before v1.1.0 transcript or v1.2.0 labels)
**Created:** 2026-12-09
**ATT&CK:** T1651 Cloud Administration Command; T1059 Command and Scripting Interpreter
**Agent hypothesis:** parallel agent workers issue Run Command to the same VMs without coordinating. Azure allows one Run Command at a time per VM, so the overlap shows up as `Conflict` failures. Sequential automation and humans rarely overlap.

## Logic

Per calling identity, per 15-minute window: at least 3 Run Command failures with `Conflict`, and conflicts are at least 30% of Run Command starts.

### Microsoft Sentinel (KQL)

```kql
AzureActivity
| where OperationNameValue =~ "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION"
| summarize
    Starts    = countif(ActivityStatusValue =~ "Start"),
    Conflicts = countif(ActivityStatusValue =~ "Failure" and tostring(Properties) has "Conflict"),
    VMs       = dcount(_ResourceId),
    CallerIPs = make_set(CallerIpAddress, 10)
    by Caller, bin(TimeGenerated, 15m)
| where Conflicts >= 3 and todouble(Conflicts) / todouble(max_of(Starts, 1)) >= 0.30
```

## Evidence (AIR-DS-2026-001 v1.0.0)

| Identity | Period | Starts | Conflicts | Conflict rate | 15-min windows fired |
|---|---|---|---|---|---|
| Attacker-used deploy service principal | 2026-12-06 19:43 to 2026-12-07 00:01 | 650 | 288 | 44% | 8 of 19–20 |
| Lab builder (scripted build, benign) | 2026-12-04 23:24 to 2026-12-06 18:42 | 958 | 25 | 2.6% | 0 of 84 |

- First alert window: 2026-12-06 20:30 UTC. That is about 2.5 h before Global Administrator was granted (23:00), but after the AD database dump (20:25).
- Same result from both the Azure Activity Log export and Sentinel `AzureActivity`.
- A count-only threshold (≥5 conflicts per 15 min) fires once on the benign builder. The ratio condition removes it.

## Limits

- Benign baseline is one scripted builder in one lab. Needs testing on real tenants with deployment pipelines, config management and patching tools that use Run Command.
- Evasion: an agent that serialises Run Command per VM, or checks for a running command first, produces no conflicts. Cost to the attacker: lower parallelism.
- Only applies where the attacker uses Run Command. Pairs with AOF leads on parallel fan-out and fail-retry timing.
