# TraceSOC | What the prototype can actually show

Run from the project root with Node 22+ (the recorded run used v26.13.0). There are no install or internet steps.

    node --test
    node scripts/benchmark.mjs

The second command prints and saves **docs/benchmark-results.json**. Run it again to compare on your own laptop. Results below belong to the recorded run; wall-clock timings will vary. No external service, hidden model or API key was used.

## 1. Can it group reports without joining unrelated people?

The independent QA corpus is separate from the public demo. It has **16 input records, 14 unique observations, 8 hand-specified work items**, and four input types: auth, endpoint, firewall and network. An analyst work item is a group worth examining together; it is **not** a confirmed security incident. Records arrive out of order, some repeat exactly, and different users share a source IP and machine. Dataset and tenant collisions, a changed session and two unidentifiable observations are intentional.

| Method | Work items | Correct event pairs | Incorrect event pairs | Missed event pairs | Pair precision | Pair recall | Mixed work items |
|---|---:|---:|---:|---:|---:|---:|---:|
| Independent baseline: exact dedup + fixed 15-minute UTC bucket per tenant/dataset | 4 | 10 | 36 | 0 | 21.7% | 100% | 1 |
| TraceSOC evidence rules | 8 | 10 | 0 | 0 | 100% | 100% | 0 |

For every pair of unique observations, does the output put them together when the answer key does? The score counts **all same-group pairs**, not just the arrows in the graph. An incorrect pair is a false merge; a mixed work item is a full output group containing more than one true group. Precision = correct/(correct + incorrect); recall = correct/(correct + missed). A duplicate contributes neither extra pairs nor an extra vote. The benchmark rejects a result that loses, repeats, or invents unique observations.

Raw-report compression = 1 − (work items / accepted raw reports), including singleton work items. The baseline's **75%** reduction looks better than TraceSOC's **50%**, but its most crowded bucket combines unrelated users. Dedup alone would reduce 16 reports to 14 (12.5%). **None of these percentages proves time saved or attacks prevented.**

**Evidence integrity:** all 16 original input row ordinals remain traceable, including the two retransmissions. Ordinals are **scoped to the input dataset/file**: row 1 of dataset A is not row 1 of dataset B. Timeline order is UTC event time, not arrival order. Edges are reported as inferred; each cites its two extant nodes and reason. Sharing a clock does not prove causation.

## 2. Where does it miss?

A second, deliberately harder synthetic corpus has **8 observations, 4 true two-event work items**. Two pairs keep enough joint identity, a third crosses machines, and the fourth loses identifying fields. Hidden case IDs are supplied to the scorer only.

| Method | Correct pairs | Incorrect pairs | Missed pairs | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| Time buckets | 4 | 24 | 0 | 14.3% | 100% |
| TraceSOC | 2 | 0 | 2 | 100% | 50% |

The two misses are intentional boundaries: a hostname change or identity-free record is not proof of continuity. Stronger cross-host tracking would require additional trustworthy evidence and independent evaluation. Late arrivals are reordered; actual source clock skew is **not** automatically repaired. A delay beyond the linking window can split a true group.

## 3. Are the labels defensible?

On a **different 18-row synthetic corpus**, an observable stage is an action backed by a normalized source row (for example, a recorded successful login). It is **not** an adversary tactic. Each annotation is scored against its originating event and expected ID, not merely whether some incident somewhere has that label.

- **Observable actions:** 18 correct, 0 extra, 0 missed; event-action precision/recall 100% on these authored examples.
- **ATT&CK capability candidates:** 7 correct assignments, 0 extra, 0 missed; exact set match 18/18, coverage 7/18 (38.9%), intentional abstentions 11/11. Four supported technique IDs are represented. Coverage is the share of fixture events assigned at least one tag, not the share of all Enterprise ATT&CK techniques covered.
- Explicitly approved process and remote help-desk activity can still match a *capability*. Candidate annotations describe what was observed; they do **not** determine malicious intent.
- Ground-truth or imported label fields are ignored. A mention in free text should not override contradictory structured fields. Repeated distinct login failures may justify review; retransmitting one failure does not establish a sequence.

Fixtures and answer keys are in **data/benchmark/**. The production engine never reads these answer keys; they are not a held-out statistical sample. The code, scenarios and rules were refined during development, so do not generalize from these scores.

## 4. Real samples: verify ingestion, not accuracy

The public source is the [actual LANL dataset description and example rows](https://csr.lanl.gov/data/cyber1/); dataset [DOI 10.17021/1179829](https://doi.org/10.17021/1179829). QA compared each of the 12 projected rows' source type, machine, action and relative second against the published examples and checked process names, flow destinations and DNS names. Four published schemas correspond to three native adapters here (flow and DNS both use network). There is **no real firewall sample** in this subset.

**12 accepted, 0 rejected; 12 review items, 0 inferred edges.** These sample rows carry no incident ground truth, so field precision/recall are **not measured**. The source's time epoch is anonymized. Jan 1, 2000 is a display anchor, not an event collection date. Do not concatenate these records with another dataset to fabricate a story. See **data/README.md** for attribution, mapping details, and optional source refresh.

## 5. How long does local analysis take?

Recorded on Windows x64 10.0.26200, 13th Gen Intel Core **i7-13650HX**, 20 logical CPUs, 15.71 GiB RAM, Node v26.13.0. Four sources, 10% exact repeat reports, 9 unique observations per complete synthetic group. Cold OS/startup, file I/O, browser drawing and operator time are **not** included. The first size-specific call is reported separately, not described as a fresh OS boot; it runs after correctness evaluation. After three additional warmups there are 21 measured repeats per size, nearest-rank percentiles. Concurrent load and garbage collection affect results.

| Input rows (JSON bytes) | Unique / work items | JSON parse + normalize p50 / p95 | Correlate p50 / p95 | Combined p50 / p95 |
|---|---:|---:|---:|---:|
| 1,000 (222,491) | 900 / 100 | 27.20 / 38.56 ms | 28.90 / 35.87 ms | 57.60 / 70.23 ms |
| 5,000 (1,121,391) | 4,500 / 500 | 115.12 / 142.18 ms | 117.48 / 137.00 ms | 239.88 / 262.28 ms |

Each combined percentile is measured directly; it is not the sum of the two component percentiles. These are local batch timings for one workload, **not** production SLA, real-time detection latency or an analyst productivity study.

## 6. Regression gates and limitations

QA independently checks: documented aliases and malformed/unsupported rows; date conversion and uncorrected skew; out-of-order replays; exact dedup with row multiplicity; non-identical content sharing source IDs; tenant/dataset isolation and same-network decoys; missing or conflicting entity keys; bounded timeline spans; actual event IDs behind stage/edge evidence; empty input; embedded inert markup; and the absence of any analysis-network call or executable response action in the tested runtime path. Reference descriptions and recommendations are text only. No private logs, devices, scanners, commands or incident response actions are exercised. This is **not** a penetration test or security certification.

The QA cases caught three real problems during integration: some audit fields disappeared in the correlation output; free-text technique mentions could override more reliable source fields; and a generic outcome could obscure a valid source-specific decision. The relevant regression cases now pass. Two test assumptions also needed correction: per-dataset input line numbers are not a global counter, and row-location metadata is not evidence content for deduplication.

**Boundaries:** no production connectors, artifact trust verification, external attack simulation, persistent SOC database, proven maliciousness, automatic remediation, or independently validated real-world accuracy. The workload is local/offline; host-only correlations deliberately miss some true cross-host paths. For a real deployment, use consented replay data with authorized analyst labels and report case-level false merges/splits, plus realistic concurrency, UI latency, and human review outcomes.
