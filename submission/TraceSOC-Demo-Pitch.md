# TraceSOC | Three-minute prototype walkthrough

**Format:** One continuous, real-time take of the actual local web application. Neutral computer narration; no face, music, stock footage or production data. The final MP4 uses a single visual take with no interior cuts or time compression. English captions are embedded as an optional track and supplied as a separate SRT. Nothing is posted automatically.

## Run of show and reproducible demo checklist

### 00:00–00:16 | Define the analyst’s decision: relationship or coincidence.

**On screen:** Open the local investigation workspace.

**Spoken:** An analyst sees failed sign-ins, a new service, and a network alert. Three tools, three timelines. Are these one investigation or three coincidences? TraceSOC puts the explanation right next to the evidence.

### 00:16–00:36 | Demonstrate uncertainty on public, de-identified telemetry.

**On screen:** Import data/recorded-lanl.json; then open Recorded LANL to show the source label. 12 input, 12 unique, 12 cases; no inferred relationships. Four original feed types, three normalized categories. No ground-truth attack labels.

**Spoken:** First, a reality check. These twelve records come from the public Los Alamos security data set. We import the file locally. Without strong shared identifiers, the workbench leaves twelve separate observations. It does not invent an attack to make a better-looking graph.

### 00:36–00:55 | Watch mixed records arrive and duplicates collapse.

**On screen:** Load sample; play through the complete event replay. Check 17 input, 16 unique and 6 cases. Select work-17. This is synthetic data.

**Spoken:** Now load the labeled training scenario. This one is synthetic, so we can deliberately test duplicates and misleading coincidences. Seventeen input rows become sixteen distinct observations and six reviewable cases. Let's follow the workstation seventeen case.

### 00:55–01:17 | Distinguish facts from possible relationships.

**On screen:** Inspect a graph event, then inspect an inferred relationship. Check the rationale, references and heuristic linkage score.

**Spoken:** Here, nine observations are connected. Select an event and you can see what the source actually recorded. Select a connecting line instead and you see a different kind of claim: two observations probably belong together. The reason and both evidence references are inspectable.

### 01:17–01:40 | Read the chronology; do not infer motive from sequence.

**On screen:** Open timeline; inspect the service-registration row and its local source record. Expand candidate attribution.

**Spoken:** Read the timeline from the beginning. There are failed sign-ins before a successful remote login. Later, the endpoint records a service registration. Network records show activity afterward. Timing gives us an order, not a verdict. An administrator doing legitimate maintenance could produce some of the same evidence.

### 01:40–02:02 | Demonstrate missing evidence without inventing a stage.

**On screen:** Omit endpoint, watch 17/16 → 13/12 input/unique. The selected chain falls from 9 to 7 events. Check explicit omission in ingestion notes. Other supported links can retain a high score.

**Spoken:** What if the endpoint feed goes missing? Watch the input and case counts as we omit it and replay the same scenario. The main case now has seven observations, not nine. The remaining links can still be strong. The missing service evidence cannot be claimed.

### 02:02–02:25 | Demonstrate a human decision without response execution.

**On screen:** Restore the feed. Open response review, enter a note, approve only the recommendation, and verify the review log. No account, host or firewall changes.

**Spoken:** Restore the feed, then open the response review. The analyst can ask for an approved change ticket and compare the sign-in with the identity provider. I'll approve the proposed review. That's a local annotation. No host was isolated, no account was disabled, and nobody was contacted.

### 02:25–02:43 | State what the independently tested fixture supports and where recall falls.

**On screen:** While the case remains visible, narrate the separate benchmark: 10/10 labeled pairs, 0 false pairings on the base synthetic fixture; 2/4 on the harder fixture. These labels and metrics are NOT the LANL sample or demo dataset. See docs/benchmark-results.json.

**Spoken:** On a separate synthetic benchmark, the engine found all ten labeled event pairs with no extra pairings. On a harder set with incomplete or cross-host identities, it found only two of four. Good precision does not make missing evidence appear.

### 02:43–03:00 | Show the safe sharing option and close on the limitation.

**On screen:** Download the redacted case summary; it exports counts and a review state, not event details. The recording returns to the same local case.

**Spoken:** The redacted export lets a reviewer share a case summary without exporting the underlying event details. TraceSOC is a local prototype, not a live monitoring service. Its value is simple: show what happened, show why the events were linked, and leave the decision with the analyst.

## Reproduce and verify

1. From the project root, run `npm start` on a machine with the documented Node version. Open the loopback address printed by the app.
2. Execute the route above using the supplied sample. A click to approve is a local review annotation only. Do not treat a group, score or candidate technique as proof that an attack occurred.
3. For the benchmark separately, run `npm test` and `npm run benchmark`. Read the metrics with their dataset and matching definition; production performance is unknown.
4. Before any public submission, confirm the event rules for narration and hosting, and obtain the owner’s approval to upload this local file. If the event specifically requires team-member narration, use these notes to re-record live.
