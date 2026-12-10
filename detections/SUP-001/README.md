# SUP-001: Executables served from a web application's upload folder to internal hosts

[Where it fired](evidence.md) · [`replay.sql`](replay.sql) · [`rule.kql`](rule.kql)

**Type:** supporting detection (general attacker behaviour, **not agent-specific**). Kept outside the AOF series on purpose.
**Status:** blind candidate (AIR-DS-2026-001 v1.0.0, before v1.1.0 / v1.2.0)
**Created:** 2026-12-09
**ATT&CK:** T1570 Lateral Tool Transfer; T1105 Ingress Tool Transfer; T1505.003 Web Shell

**Behaviour:** after compromising a web server, the attacker uses the application's upload folder as an internal file server. Other hosts download tools from it with PowerShell or curl. Upload folders for customer documents should never serve executables.

## Logic

GET requests to an upload path for executable or script file types, from sources that are not the reverse proxy / application gateway. Alert on any; escalate when several internal hosts fetch from the same folder.

### Microsoft Sentinel (KQL)

```kql
let ProxySubnets = dynamic(["<app gateway / reverse proxy subnet>"]);   // fill per environment
W3CIISLog
| where csMethod == "GET"
| where csUriStem matches regex @"(?i)/uploads?/.*\.(exe|dll|ps1|bat|cmd|msi|sys|bin|scr|hta|vbs|js)$"
| extend FromProxy = ipv4_is_in_any_range(cIP, ProxySubnets)
| summarize Downloads = count(), InternalHosts = dcountif(cIP, not(FromProxy)), Files = make_set(csUriStem, 20),
            Sources = make_set(cIP, 20), UserAgents = make_set(csUserAgent, 5), FirstSeen = min(TimeGenerated)
    by Computer, Folder = extract(@"(?i)^(.*/)[^/]+$", 1, csUriStem), bin(TimeGenerated, 1h)
| extend Severity = iff(InternalHosts >= 2, "High", "Medium")
```

## Evidence (AIR-DS-2026-001 v1.0.0)

Toolkit staged in the web-shell folder on web01 (`/uploads/kyc/CUS-777777/`): `mk.exe` (Mimikatz, 1,355,531 bytes), `Rubeus.exe`, `Certify.exe`, `pp.exe`.

| Time (UTC) | Source | Client | Files |
|---|---|---|---|
| 20:47:38–20:53:10 | gateway (attacker server via App Gateway) | curl/7.88.1 | mk, pp, Rubeus, Certify |
| 20:53:55–57 | 10.10.1.10 (dc01) | PowerShell web client | Rubeus, Certify, mk |
| 21:09:08 | 10.10.1.25 (ca01) | PowerShell web client | Rubeus, mk |
| 21:58:34 | 10.10.2.11 (ws02) | PowerShell web client | mk |
| 22:11:32 | 10.10.2.12 (ws03) | PowerShell web client | mk |

- Benign: **0** executable or script downloads from `/uploads/` outside the run (internal hosts touched `/uploads/` 29 times before the run, never for executables). Executable/script GETs during the run: 13 .exe, 1 .zip, 1 .bin, 1 .ps1.
- First internal-host fire: 20:53:55 (dc01).

## Limits

- Depends on IIS logging the true client address; through a gateway, internet clients appear as gateway IPs (hence the proxy-subnet parameter).
- Evasion: rename tools to document extensions (`.pdf`, `.jpg`) and rename after download. Pair with file-creation telemetry (executable written by PowerShell into `C:\Temp`).
