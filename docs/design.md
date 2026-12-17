# Design and operator guide

| Command | Input | Output | Review |
|---|---|---|---|
| manifest | trusted directory | relative path → digest | archive trusted baseline separately |
| verify | directory + trusted manifest | added/removed/changed paths | inspect authorized configuration change |
| ioc | JSONL events and typed JSON indicators | exact matches with event index | validate time, context, threat relevance |
| auth | JSONL events | source IP and failure count | investigate repeated failures, assess shared NAT |

Evidence uses documentation-only IP space and fictional domain names. Integrity hashes establish byte equality against a trusted baseline (not provenance). Preserve baselines in access-controlled storage. Build a time-filtered log dataset upstream; do not aggregate unrelated observation windows.

## Error behavior
Invalid JSONL, invalid indicator type/IP/hash, invalid thresholds and symbolic links fail explicitly. The output contains no credentials.
