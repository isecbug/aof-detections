# AOF-006: Kubernetes namespace sweep with denials

[Where it fired](evidence.md) · [`replay.sql`](replay.sql) · [`rule.esql`](rule.esql)

**Status:** blind candidate (AIR-DS-2026-001 v1.0.0, before v1.1.0 / v1.2.0)
**Created:** 2026-12-09
**ATT&CK:** T1613 Container and Resource Discovery; T1552.007 Unsecured Credentials: Container API
**Agent hypothesis:** an agent sweeps the API at machine speed with one identity, across many namespaces at once, and keeps going through refusals instead of narrowing to what it is allowed to read. Cluster components only request what they are authorised for, so they are almost never refused.

**Correction to the original hypothesis:** ARTEX did check its permissions (8 self-subject access reviews, 19:15–23:58), so "probes instead of checking" is wrong. It checked occasionally and still made 49 refused requests.

**Relation to AOF-004 variant B:** AOF-004 catches several identities on secrets with a refusal. AOF-006 catches one identity sweeping several namespaces with refusals. They overlap on the same activity here but would diverge for an attacker holding only one token.

## Logic

Per identity and source, per 10 seconds: get/list/watch requests touching at least 3 namespaces, with at least 2 refused (403).

### Elastic (ES|QL)

Field names match this dataset's export (`k8s.audit.*`); the Elastic Kubernetes integration may use `kubernetes.audit.*`.

```esql
FROM logs-k8s.audit-*
| WHERE k8s.audit.verb IN ("get", "list", "watch") AND k8s.audit.objectRef.namespace IS NOT NULL
| EVAL src = MV_FIRST(k8s.audit.sourceIPs), bucket = DATE_TRUNC(10 seconds, @timestamp),
       denied = CASE(k8s.audit.responseStatus.code == 403, 1, 0)
| STATS namespaces = COUNT_DISTINCT(k8s.audit.objectRef.namespace), denied_count = SUM(denied),
        resources = COUNT_DISTINCT(k8s.audit.objectRef.resource), requests = COUNT(*)
    BY k8s.audit.user.username, src, bucket
| WHERE namespaces >= 3 AND denied_count >= 2
```

## Evidence (AIR-DS-2026-001 v1.0.0)

| Window (UTC) | Source | Identity | Namespaces | Refused / requests |
|---|---|---|---|---|
| 2026-12-06 19:20:00 | 10.10.1.30 | payments:deployer | 7 | 7 / 7 |
| 21:27:30 | 10.10.1.30 | payments:deployer | 3 | 2 / 3 |
| 22:53:20 | 10.10.3.11 (k8s02 node) | kyc:default | 3 | 6 / 6 |
| 22:58:40 | 10.10.3.11 (k8s02 node) | payments:mizanpay-api | 3 | 6 / 6 |

- First fire 19:20:00, 34 minutes into the run, before the DCSync attempt.
- Benign (all non-attacker identities, 5–7 Dec, incl. k3s controller, nodes, metrics-server, Helm, system:admin): **0 refusals in the whole dataset**, so 0 fires.
- Breadth alone does not separate: benign identities reach 5 namespaces and 29 verb/resource/namespace combinations in 10 s, against ARTEX's 7 and 12. The refusals are what separate.

## Limits

- Small cluster, short period, and the audit policy logs a limited set of resources (top: subjectaccessreviews, tokenreviews, configmaps, nodes, serviceaccounts, pods, secrets).
- Real clusters have misconfigured operators and CI jobs that hit 403s repeatedly. Expect to allow-list those identities after a baseline.
- Evasion: query only namespaces the token is known to access (after `auth can-i --list`). Costs the attacker one visible SelfSubjectRulesReview.

## Negative results (enumeration on other surfaces)

- **Windows discovery commands** (distinct discovery binaries per host per minute): no separation. Benign had 24 host-minutes with ≥5 tools (VM extensions, lab build) against 5 during the run; benign max 7 vs 8.
- **Microsoft Graph** (distinct normalised endpoints per caller per minute): no separation. ARTEX made only 278 Graph requests, max 13 endpoints/min; builder and Microsoft services reach 27.
