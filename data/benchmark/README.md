# Independent acceptance corpus

These are invented, retrospective alert records and hand-marked event relationships, **not** real incidents or model training data. They contain no commands or attack payloads. The input and the answer key live in separate files; neither is imported by production code. Event messages have stable neutral references used only to join predictions during scoring.

The quality benchmark asks a narrow question: does the software combine the right records inside this tiny, deliberately constructed set without joining neighbours from an unrelated session, tenant or dataset? It is a regression check, not an estimate of field performance.

| Input file | Separate answer key | Unit of evaluation |
|---|---|---|
| scenarios.json | labels.json | 16 raw records / 14 unique records / 8 true groups; pairwise co-membership |
| missing-context.json | missing-context-truth.json | 8 records / 4 oracle-known pairs; two deliberately ambiguous links limit recall |
| mapping.json | mapping-truth.json | 18 observable action labels; 7 event-technique capability candidates, 11 expected abstentions |

The QA benchmark computes its time-only comparator independently of the production engine. Raw input contains no group answers. Small examples include safe ordinary metadata where a capability may apply during legitimate work. These are authored regression scenarios, **not a blind or prospective benchmark**. See [the validation report](../../docs/VALIDATION.md) for methodology and limitations.
