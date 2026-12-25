# Data, provenance and ingress

The demo is **retrospective analysis of recorded observations**, not a sensor, intrusion simulator or live blocking system. Everything needed for normal use ships locally. No packages, API keys, outbound requests or model downloads are used by the browser.

## A. Story demo (synthetic)

`demo.json` is **17 intentionally reordered alert records**, across four adapter families. There are **16 distinct observations**: N1 appears twice to exercise ingestion/analysis boundaries. One user/session/host has nine related observation IDs; other rows exercise time separation, shared NAT addresses, missing subjects and tenant isolation. The PowerShell line records only an interpreter name; there are no commands, payloads, packet captures or secrets. All hosts, people and values are fictional, and the IPs are from RFC 5737 documentation ranges. The data deliberately does not establish malicious intent. Use `datasetId:"demo"`.

`demo-truth.json` is **evaluation only**, keyed by source record IDs. It contains the fixture author's intended group and counterexamples; it is not a security ground truth. Do not feed it to the normalizer, correlate on labels or include it in the browser workflow.

## B. Reported enterprise metadata (real observations; not an attack benchmark)

`recorded-lanl.json` is a **12-record projection** of four sets of examples publicly displayed on the [Los Alamos National Laboratory dataset description](https://csr.lanl.gov/data/cyber1/): three real Windows authentication records, three process start/stop records, three router flows and three DNS resolutions. The underlying dataset covers 58 days; this replay does not. The author-provided samples include no confirmed malicious labels and should not be described as known benign attacks, known positives, or a source of detection precision/recall. The examples are not a single incident. No firewall rows appear in this real slice (the synthetic fixture exercises that adapter). A quiet or disconnected graph on this replay is expected.

- **Dataset:** A. D. Kent, *Comprehensive, Multi-Source Cybersecurity Events*, Los Alamos National Laboratory, 2015, [DOI 10.17021/1179829](https://doi.org/10.17021/1179829).
- **Paper:** A. D. Kent, *Cybersecurity Data Sources for Dynamic Network Research*, in *Dynamic Networks in Cybersecurity*, Imperial College Press, 2015.
- **Usage:** LANL states on the source page that it waived copyright and related or neighboring rights to the extent possible; its page asks users to cite the dataset and paper. Only publicly displayed, de-identified metadata are reused. No registration or large archives were accessed.
- **What changed:** Source IDs such as C625 and U147 are LANL aliases, not real names. `record_id` and `tenant` are locally assigned. The auth `user` selects the destination account and `host` the origin computer. Router total bytes are described as *total*, not mislabeled outgoing bytes. The records retain `source_second`. The real calendar dates are undisclosed. Source second 1 maps to **2000-01-01T00:00:00Z**, solely to draw a relative timeline; this is not the collection date. Never merge these times or IDs with another dataset. Use `datasetId:"recorded-lanl"`.
- **Optional repeatability** (Python stdlib, internet only to refresh this optional slice): `python data/refresh-lanl.py` fetches the HTML description, reads only its four published example tables, validates their 3-row shapes and writes the same local JSON. It neither downloads nor executes any packet or event payload. Published table-content SHA-256 at verification: `44877f968593122f0033cdd63523eda2407707ff5fdcd96438c104a0c87f9803`. Different output after a future refresh means the source changed; review before comparing.

## Local ingestion contract

```js
import { normalize, parseInput, INPUT_LIMITS } from "../src/ingest.mjs";
const rows = parseInput(text, "auto");  // or json, csv, ndjson, jsonl
const {events, rejected, warnings} = normalize(rows, {source:"generic", datasetId:"run-01"});
```

- JSON: an array, one event object, or a top-level object with an events array. NDJSON: one object per nonblank line. CSV: a unique header row, rectangular fields, quoted commas, doubled quotes and quoted multiline values. BOM and CRLF supported. `parseInput` throws on malformed/oversized files. Passing malformed text straight to `normalize` instead returns a dataset-level rejection (index null). Per-record errors use **zero-based** index; accepted `inputRow` is **one-based** data record ordinal (not physical line number for multiline CSV).
- Mixed imports should supply `source` per record. On a homogeneous file supply the default source in options. A supplied, unknown source is rejected, not silently coerced to generic.
- Auth: success/failure, logoff or 4624/4625/4634; endpoint: process starts/stops (1, 4688/4689) and registered Windows service events (7045/4697); firewall: allow/deny/drop; network: DNS queries, observed flows or transfer byte summaries. Generic: caller supplies a compact action token. Preserve previously standardized action names. No inferred ATT&CK claim arises from routine events or imported labels.
- Required clock: an ISO date/time with UTC or numeric offset, or 10-digit Unix seconds/13-digit Unix milliseconds. Ambiguous or impossible dates are rejected rather than interpreted in the analyst's local timezone. Local display may use real or explicitly synthetic UTC time.
- Canonical fields: id, datasetId, timestamp, source, tenant, host, user, session, action, severity (0–10), message, eventId, inputRow. Optional: eventCode, sourceIp, destinationIp, destinationHost, processName, service, protocol, query, bytesOut. `eventId` identifies a source record where supplied; `eventCode` describes an event type. No missing account/session/host is filled from IP or another alert. Optional severity defaults indicate observation priority, **not** compromise probability.
- Bounds: 2 MiB encoded text, 10,000 rows, 64 top-level fields, up to 4,096 characters per field. Already parsed arrays additionally observe a bounded aggregate scalar field budget. Text retained in normalized messages is limited to 512 characters and identifiers to 180. Unknown raw/nested columns are discarded; do not import sensitive messages because the message field itself is retained locally.
- Stable ID is a source-prefixed, 64-bit **non-cryptographic** local fingerprint over a deterministic projection, including dataset and tenant. It is a correlation/dedup key, **not forensic chain of custody**. Changing evidence can change the ID even when a source's record number is reused. Input order, unknown columns, and truth/technique fields do not affect it. Ingestion preserves repeats; graph logic deduplicates them and may retain duplicate provenance.
- For prototype comparisons of these fixtures only, the source labels, subset incompleteness, replay anchor, and distinction between **observed metadata and inferred relationship** must travel with the results.

