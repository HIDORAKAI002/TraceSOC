# TraceSOC
**AICUXORA · Cybersecurity PS-08 · Autonomous Multi-Source SOC Alert Correlation and Attack-Path Reconstruction**

An analyst sees three failed sign-ins, a successful remote session and an endpoint event. Another user behind the same gateway signs in ten seconds later. Which records belong in the same investigation? TraceSOC groups records when their **identity context and timestamps** support it. Select a link to inspect the events and the rule that joined them. A graph is a hypothesis for review, not proof of a compromise.

![Local processing architecture](submission/Architecture.png)

## Run on your laptop

Requires Node.js 20 or newer with npm and a modern browser. There are no runtime packages to install. Open a terminal in the project directory:

~~~sh
npm start
~~~

Open **http://127.0.0.1:4173**. The Node server only serves static assets on loopback. All processing is in the browser. No accounts, database, hosted model, paid API, GPU, camera or sensor is required. Stop with `Ctrl+C`. To choose another port in PowerShell, run `$env:PORT="4180"; npm start`, then open the corresponding localhost URL. Do not open index.html directly: the browser needs an HTTP origin for ES modules.

## Try a two-minute investigation

1. Start with the bundled synthetic sample. Look for the `work-17` case spanning all four source families. The queue also retains isolated observations.
2. In the evidence chain, select the successful remote sign-in or process start. Check its UTC time and source evidence. Select a link to inspect the underlying pair. A score of 0.94 is a rule strength, **not** a 94% chance of attack.
3. Look at the `work-42` group. It shares a gateway address with the main case, but its workstation, user and session differ. It stays separate despite the close timestamps.
4. Compare the replay with the endpoint source excluded. Its process evidence is no longer available. A missing source does not prove that no process ran.
5. Review a recommended next check. Recording a simulated review does not send a command, block an IP or disable an account. Export locally only if you need a report. Full evidence exports can contain identifiers and messages; review even a redacted summary before sharing.

## What the numbers mean

The bundled story has **17 input rows**, **16 distinct events** and **6 review groups**, including singletons. By the explicit definition `1 - groups / accepted rows`, the queue is 64.7% smaller on this example. This is **not** a detection rate, accuracy claim or time-savings estimate. The main synthetic case has nine observations linked by eight inferred edges.

Use the separate acceptance fixtures to inspect grouping and mapping behavior. See [validation](docs/VALIDATION.md) for denominators, baselines, machine-specific runtime and limitations. From the project directory:

~~~sh
npm test
npm run benchmark
~~~

## Work with other records

Choose Import logs for JSON, NDJSON/JSONL or CSV. Prefer de-identified records you are authorized to analyze. For mixed data set each record's source, year-month-day timestamp with timezone, and action or source-specific outcome/operation. To support a more reliable link, include tenant, host and session. Missing identity is not silently filled in. The loader caps encoded input at **2 MiB / 10,000 rows**. Retained message text may itself contain personal data.

Data has three distinct purposes:

| Location | Origin | Use |
| --- | --- | --- |
| `data/demo.json` | Invented, four source families | Interactive narrative and edge inspection |
| `data/benchmark/` | Separate, hand-labeled synthetic regression fixtures | Compare grouping with baselines; evaluate candidate labels/abstention |
| `data/recorded-lanl.json` | Twelve de-identified, published LANL authentication, process, network-flow and DNS examples | Test real metadata ingestion only; no malicious outcome labels or confirmed incident |

The full public dataset spans 58 days; this sample does not. Its timestamps use a documented synthetic anchor and should not be joined with the story fixture. For the exact transformation, licensing and paper citation, see [data/README.md](data/README.md). Dataset: A. D. Kent, *Comprehensive, Multi-Source Cybersecurity Events*, [Los Alamos National Laboratory](https://doi.org/10.17021/1179829).

## Repository guide

- [Technical documentation](docs/technical.md): adapters, identity rules, bounded timing, provenance, limitations.
- [Validation report](docs/VALIDATION.md): tests, controlled evaluation and reproducibility.
- `src/ingest.mjs`, `src/engine.mjs`, `src/techniques.mjs`: deterministic processing; `src/app.mjs`: browser review interface.
- `scripts/start.mjs`, `tests/`, and `scripts/benchmark.mjs`: local launch and checks.
- [Architecture PNG](submission/Architecture.png) and [presentation PDF](submission/TraceSOC-Pitch.pdf): judging materials.

## Boundaries

This is a read-only prototype for analysts and teaching labs, not a deployed SIEM or a production incident-response service. It does not authenticate analysts, validate forensic chain of custody, infer intent, correct source clock errors, observe live hosts, or execute remediation. Scopes prevent accidental cross-tenant matches; they are not access control. A session may split when identifiers are incomplete or reused, activity crosses a host or the time limit expires. The four ATT&CK rules cover only specific observable capabilities. A low score or empty graph is not an all-clear.

