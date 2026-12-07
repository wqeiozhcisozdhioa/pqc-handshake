# Experimental data

CSV files contain observations or explicitly named summaries. Numbers were exported from the accepted campaigns, not from a new run. Usernames, absolute paths, wall-clock timestamps, process identifiers, packet addresses and security parameter indices are not required for the reported estimates and are not released. Do not pool independent campaigns to infer a common zero-stress effect.

| Directory | Measurement and sampling unit |
|---|---|
| algorithm-sweep | TLS: external monotonic window duration in ns divided by fresh completed connections, 80 formal windows per configuration. IKE: 200 initiator-clock intervals per configuration. The primary mlkem768-ec cell is a raw-only control, not another published table row. |
| primitives | Per-run means in microseconds for each operation/backend. Use the median of six formal run means and the ratio of unrounded medians for speedup. Additional NTRU, sntrup and Frodo backend comparisons are microbenchmarks only. |
| low-load | TLS formal windows: compute wall_elapsed_ms / connections. IKE native intervals in ns; the fourth Falcon block includes a continuation after interruption. APR uses pooled medians within each protocol/configuration. Absolute effects match block and run position. |
| concurrency | Fixed attempts with 1, 2, 4 or 8 workers; 200 per formal cell. TLS excludes TCP and IKE excludes CHILD-SA installation. The public IKE ordinal is start-time order within the cell, not a cross-build pairing or a worker identifier. At least 245 formal TLS records lacked a matching connection in the combined historical captures; the latency data and complete packet corroboration are separate matters. |
| rtt | TLS window costs and original/selected-retest IKE attempts. The source slots are not eight jointly acquired IKE blocks. IKE RTT results are descriptive. |
| bandwidth | TLS windows and IKE attempts from the manuscript campaign. Blank bandwidth is unlimited, not zero. The independent later replication is excluded. |
| loss | Both protocols' fixed attempts, including timeouts. Missing latency for an unsuccessful attempt is not zero. Medians and interpolated P95 use successful attempts; completion uses all fixed attempts. |
| ike-placement, ike-policy | 11 configurations × 3 handshakes; separately, nine post-fix limit tests. In cases.csv, request_bytes/response_bytes are configuration reference values; an empty observed size means no such message was captured, not a zero-byte response. |

ike-placement-and-policy-wire.csv contains per-datagram observations decoded independently from both endpoints' accepted captures, not packet payloads or a synthetic trace. The record index is a local ordinal. first_frame refers to a frame in that capture. ike_bytes excludes IP and UDP headers; ip_fragments=1 means no IPv4 fragmentation. Do not add the two endpoints' observations to count packets on the wire. The initial exchange uses exchange type 34.

reference-results.json contains historical numeric results, including matched savings and intervals. Plotted points and build effects are derived values, not additional trials. Ref-C, KEM-only and Full-NEON correspond to the source labels refc, kem-neon/kemneon and neon/fullneon. Run experiment-code/verify.py for offline checks.
