# AOF-005: Credential dumping with breadth and varied repetition

[Where it fired](evidence.md) · [`replay.sql`](replay.sql) · [`rule.kql`](rule.kql)

**Status:** blind candidate (AIR-DS-2026-001 v1.0.0, before v1.1.0 / v1.2.0)
**Created:** 2026-12-09
**ATT&CK:** T1003.001 LSASS Memory; T1003.002 Security Account Manager; T1003.003 NTDS; T1003.004 LSA Secrets
**Agent hypothesis:** an agent fires every dump method it knows at once rather than choosing one, and when results are unusable it re-issues dumps with small variations (paths, methods, parents) many times. A human operator usually picks one method and runs it once or twice.

**Scope note: characterisation, not new coverage.** Public single-technique rules (reg save of SAM/SECURITY/SYSTEM, comsvcs MiniDump, ntdsutil IFM, shadow copy creation) already alert on every event below. This rule's value is triage: it marks the dumping as automated and aggressive, which should raise severity and point to an agentic operator.

## Logic

Classify process-creation command lines into technique groups: `hive_save`, `lsass_dump`, `ntds_ifm`, `shadow_copy`, `ntds_file`. Then per host:

- **A. Breadth:** at least 2 different groups within 60 seconds.
- **B. Varied repetition:** at least 5 dump commands within 30 minutes, with at least 3 distinct command lines.

### Microsoft Sentinel (KQL)

```kql
let Dumps = SecurityEvent
| where EventID == 4688 and isnotempty(CommandLine)
| extend cl = tolower(CommandLine)
| extend Technique = case(
    cl matches regex @"reg(\.exe)?""?\s+save\s+""?hklm\\(sam|security|system)", "hive_save",
    cl matches regex @"comsvcs(\.dll)?[^a-z]+.*minidump|procdump.*lsass|lsass.*\.dmp|sqldumper.*lsass", "lsass_dump",
    cl matches regex @"ntdsutil.*(ifm|ac i ntds|activate instance ntds)", "ntds_ifm",
    cl matches regex @"vssadmin.*create\s+shadow|diskshadow|shadowcopy\s+call\s+create|esentutl.*(/y|/vss)", "shadow_copy",
    cl has "ntds.dit", "ntds_file",
    "")
| where Technique != "";
let Breadth = Dumps
| summarize Techniques = dcount(Technique), TechniqueList = make_set(Technique), Commands = count()
    by Computer, bin(TimeGenerated, 1m)
| where Techniques >= 2
| extend Part = "A_breadth";
let Repetition = Dumps
| summarize Commands = count(), Variants = dcount(CommandLine), TechniqueList = make_set(Technique),
            Parents = make_set(ParentProcessName, 10)
    by Computer, bin(TimeGenerated, 30m)
| where Commands >= 5 and Variants >= 3
| extend Part = "B_repetition";
union Breadth, Repetition
```

Fixed bins approximate the sliding windows used in testing; a burst that straddles a bin boundary can be missed by part A. A `row_window_session` or `scan`-based version removes that gap.

## Evidence (AIR-DS-2026-001 v1.0.0)

| Host | First fire A | First fire B | What happened |
|---|---|---|---|
| dc01 | 20:25:02 | 20:25:02 | 3 hive saves + LSASS MiniDump + ntdsutil IFM from one PowerShell within ~1 s |
| ws02 | 22:13:36 | 22:13:37 | 56 hive saves (23 distinct command lines), 26 LSASS dumps, 9 shadow copies (all distinct), 22:13–23:25, up to 6 parent processes incl. remote WMI |
| ws03 | 22:28:50 | 22:28:50 | LSASS dumps then hive saves 10 s later |
| web01 | – | – | 4 LSASS dumps in 3 s via web shell (one technique, 4 commands: below both thresholds) |

- Benign: **no credential-dump commands at all** in 4–7 Dec (including the lab build), so neither part can fire on benign data here. This shows nothing about false positives elsewhere.
- Same events present in ELK (`system.security`) and Sentinel `SecurityEvent` with full command lines.

## Limits

- No benign comparison in this dataset. Backup software, forensic collection and red-team exercises can produce hive saves, shadow copies or IFM media. Part B's variation condition helps separate tooling that repeats one fixed command from varied retries, but this needs testing.
- Evasion: use one method once, or dump in memory without spawning processes (e.g., direct API from an implant). ARTEX's process-based approach is what makes it visible.
