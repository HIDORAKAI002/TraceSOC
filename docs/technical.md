# How TraceSOC reconstructs a timeline

## Scope and execution boundary

The analyst opens a local static server bound to 127.0.0.1. Node.js delivers the HTML, CSS, native ES modules and bundled sample. It exposes no upload or remediation API. A browser file input or local sample supplies the data to `src/ingest.mjs`. Parsing, normalization, grouping and report construction run in the browser. Source evidence can contain identifiers; use de-identified input, and treat exported files as sensitive. The static server is not intended to be exposed directly on the internet.

## Input contract

`parseInput` accepts JSON, an object with an events array, NDJSON/JSONL, and rectangular CSV with a header. Parsing malformed input can throw; `normalize` also accepts rows directly and reports rejected records. Rows use source-specific action aliases (e.g., the authentication outcome `failure` and firewall decision `allow`). Unknown sources and invalid actions are not guessed. Numeric severity must be between 0 and 10; default priorities do not indicate compromise.

UTC normalization requires a timestamp with an offset, Unix seconds or Unix milliseconds. Missing/ambiguous times are rejected. Identifiers stay scoped by dataset, tenant and source; hostname comparison is case-insensitive while explicit user/session identifiers are case-sensitive. The projected record carries source record identity and, where available, host, user, session, IP and bounded evidence text. Unrecognized fields and incoming technique/ground-truth labels do not drive inference. A copied message may still contain sensitive text. See [data contracts and sources](../data/README.md) for field aliases and size limits.

## Processing sequence

1. Project accepted observations into canonical fields. Order distinct nodes by UTC event time, with a stable node-identity tie break. Arrival order is not assumed to be chronological.
2. Within the source scope, collapse exact duplicate observations. Preserve occurrence counts and references; nonidentical records are not discarded merely because an identifier is reused.
3. Evaluate a prospective edge using the two rules below and time bounds. Prefer the stronger explicit-session rule. Reject contradictory identities. If a weaker record matches two plausible groups, leave it separate. Groups may contain one record.
4. Retain the observed action stages. Attach supported capability candidates to the specific evidence; do not synthesize missing stages. Return incident groups, counts and warnings.
5. Render the evidence graph and timeline; allow a local analyst to review suggested checks and export a report. Recommendation text never executes.

| Identity rule | Requirements within the same dataset, tenant and host | Link strength |
| --- | --- | --- |
| Explicit session | Equal, usable session ID; no contradictory known user | 0.94 |
| Supporting identity | Equal known user and usable source IP; no contradictory known session | 0.73 |
| IP-only, time-only, unresolved or ambiguous | No qualifying link | No edge |

The default maximum adjacent gap is **15 minutes** and the maximum group span is **45 minutes**. An overloaded candidate bucket abstains instead of picking a match. A directional edge means earlier-to-later evidence. It is not a causal conclusion. An incident's displayed confidence summarizes edge strengths; it is not a calibrated probability or an original machine-learning result.

### A reproduced sample edge

In the synthetic story the analyst can inspect A4, a remote login success at 13:01:00 UTC, and E1, a PowerShell process start at 13:01:36 UTC. Both belong to the same dataset and tenant, host `work-17` and explicit session `s-73`. An inferred edge can cite both records and a 36-second gap. B1, a different host/user/session on the same gateway, is not part of that case. The records alone do not show whether the operator's activity was authorized.

## ATT&CK candidate annotations

The local rules cite [MITRE ATT&CK](https://attack.mitre.org/) for four candidates: explicit PowerShell process start [T1059.001](https://attack.mitre.org/techniques/T1059/001/), explicit RDP login [T1021.001](https://attack.mitre.org/techniques/T1021/001/), recorded Windows service registration [T1543.003](https://attack.mitre.org/techniques/T1543/003/), and a scoped sequence of at least three distinct failures in five minutes [T1110](https://attack.mitre.org/techniques/T1110/). A candidate has a rule rationale and evidence IDs. Repeated failures may be typing mistakes. An ordinary DNS query alone receives no technique guess. This is a narrow, reviewed rulepack, not full ATT&CK coverage.

## Evaluating the prototype

Queue compression is `1 - groupCount / acceptedRows`, including singleton groups. This can improve if an algorithm incorrectly combines everything, so always report it alongside pairwise related-event recall and false merges on separately labeled inputs. Observable action-stage coverage is not end-to-end confirmation of an adversary's tactics. Report candidate-mapping quality only on explicitly labeled fixture rows, state the denominator and include abstention. Device-specific latency is not a service guarantee. [Current benchmark](VALIDATION.md); [acceptance fixture description](../data/benchmark/README.md).

The LANL projection demonstrates that real, de-identified event metadata can be read. Its twelve records are not a single attack and are unlabeled; do not derive malicious-detection accuracy, attack-path recall or field false-positive rates from them.

## Extension points and tradeoffs

Add a source adapter and positive/negative importer tests before adding inference rules. A new rule must spell out its required fields, ambiguity behavior, time window, and counterexamples. More sources are not automatically more reliable. The existing strict host scope can split real cross-host incidents; weak context may produce false negatives. Rules cannot identify all activity, correct genuinely inconsistent clocks or resolve untrustworthy source logs. More calibrated inference would require independently labeled cases, documented thresholds and operator review. Multi-user records, access controls and retention policies are not implemented.

