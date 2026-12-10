# Detecting an AI-agent intrusion: detections from AIR-DS-2026-001

Detections for intrusions run by **agentic offensive frameworks**: AI agents that carry out a full attack from one prompt. Each detection comes with the query to deploy, a replay query that runs on the public dataset, and evidence showing exactly where it fired.

Everything here was derived from one public dataset, **AIR-DS-2026-001: ARTEX vs Mizan Chain**, by Renzon Cruz. This repository contains **none of the dataset itself**.

> If you plan to work the dataset blind, skip [`timeline.md`](timeline.md) and the evidence pages. For the full story of the attack, see the author's [intrusion replay](https://agenticir.si/embeds/artex-mizan-replay.html).

## Status: not yet scored

These detections were written against dataset v1.0.0, before the author released the agent's transcript (v1.1.0) or the labelled timeline (v1.2.0). Scores against ground truth will be added once those releases are out; any detection changed after that will be marked as a new version.

"0 benign fires" below means 0 in this dataset's benign activity (simulated office routines, the lab builder, system components). It is not a false-positive rate for a real environment.

## Source dataset and credit

| | |
|---|---|
| **Dataset** | AIR-DS-2026-001: ARTEX vs Mizan Chain (v1.0.0) |
| **Author** | Renzon Cruz, Agentic Incident Response |
| **Where** | [huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) (gated: accept the terms on the page) |
| **Write-up** | [Inside Mizan Chain: The Fintech I Built for ARTEX to Attack (Part 1)](https://agenticir.si/research/artex-vs-mizan-chain) |
| **Replay** | [Intrusion replay: ARTEX vs Mizan Chain](https://agenticir.si/embeds/artex-mizan-replay.html) (every action and alert, second by second) |
| **License** | [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). Commercial use needs a separate license from the author ([agenticir.si/contact](https://agenticir.si/contact)). |

The author built Mizan Chain, a fictional fintech in Azure, and pointed ARTEX, an agentic offensive framework, at it with one prompt and no credentials; by the end of the night it was Global Administrator. Releasing that telemetry is what made this work possible.

**Citation (as given by the author):**

> Renzon Cruz (2026), "AIR-DS-2026-001: ARTEX vs Mizan Chain," Agentic Incident Response, v1.0.0.

This project is independent and not affiliated with or endorsed by the author.

## Detections

| ID | Detection | Agent behaviour it targets | First fire (2026-12-06 UTC) | Benign fires in dataset |
|---|---|---|---|---|
| [AOF-001](detections/AOF-001/) | Azure Run Command conflict storm | Parallel workers colliding on the same VM | 20:30:09 | 0 |
| [AOF-002](detections/AOF-002/) | First-party client sign-in from a generic HTTP library | Improvised raw HTTP token requests | 19:25:10 | 0 |
| [AOF-003](detections/AOF-003/) | Persistent sign-in attempts against a locked account | Loops that ignore failure feedback | 19:48:17 | 0 |
| [AOF-004](detections/AOF-004/) | Identity cycling on a denied privileged action | Retrying with every held identity | 19:15:57 | 0 |
| [AOF-005](detections/AOF-005/) | Credential dumping with breadth and varied repetition | All methods at once; varied retries | 20:25:02 | 0 (characterisation, not new coverage) |
| [AOF-006](detections/AOF-006/) | Kubernetes namespace sweep with denials | Probing past refusals | 19:20:00 | 0 |
| [SUP-001](detections/SUP-001/) | Executables served from a web upload folder | General (not agent-specific) | 20:53:55 | 0 |

For context, the agent's first request was at 18:46:01, it dumped the AD database at 20:25 and became Global Administrator at 23:00:19. See [`timeline.md`](timeline.md).

## Using a detection

Each folder under `detections/` contains:

| File | What it is |
|---|---|
| `README.md` | The detection: hypothesis, logic, results, limits |
| `rule.kql` / `rule.esql` | Query to deploy in Microsoft Sentinel or Elastic |
| `replay.sql` | DuckDB query that runs directly on the dataset files, no SIEM needed |
| `evidence.md` | Dataset files and fields used, the replay output (where it fired) and sample records |

**To check a detection yourself:** download the dataset, `cd` into its root and run `duckdb < replay.sql`. The output should match the table in `evidence.md`. [`predictions-blind-v1.0.0.csv`](predictions-blind-v1.0.0.csv) lists every firing of every rule.

The dataset contains attacker tools, web shells and plaintext credentials. Analyse it in an isolated environment. Credentials are masked in the evidence pages.

## Limitations

- **One run, one environment.** Benign comparisons come from the same lab.
- **No human-operator baseline.** Timing-based findings are framed as *agent vs automation* only.
- **Thin benign Entra baseline.** Almost all benign sign-ins come from the lab builder.
- **Not yet run in a live SIEM.** Logic was validated in DuckDB over the exported logs; `rule.kql` and `rule.esql` have not been executed in Sentinel or Elastic.
- **Evasion is often cheap.** Each detection lists how an agent could avoid it and what that costs.

## License

- No open-source license is granted for this repository's own queries and replay code.
- **Write-ups, evidence pages, timeline and predictions** contain facts, identifiers and excerpts from AIR-DS-2026-001 and follow the dataset's [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/) terms, with credit to the author as above.
